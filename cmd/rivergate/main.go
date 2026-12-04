package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rivergate-dev/rivergate/sdk/go/rivergate"
)

type config struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token,omitempty"`
}

const maxRequestBody = 6 << 20

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rivergate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		usage()
		return nil
	}
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:8080"
	}
	if value := os.Getenv("RIVERGATE_URL"); value != "" {
		cfg.BaseURL = value
	}
	token := cfg.Token
	if value := os.Getenv("RIVERGATE_TOKEN"); value != "" {
		token = value
	}

	switch args[0] {
	case "auth":
		return runAuth(args[1:], cfg, token)
	case "request":
		return runRequest(ctx, args[1:], cfg.BaseURL, token)
	case "org", "project", "environment":
		return runCollection(ctx, args[0], args[1:], cfg.BaseURL, token)
	case "secret":
		return runSecret(ctx, args[1:], cfg.BaseURL, token)
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runAuth(args []string, cfg config, token string) error {
	if len(args) == 0 {
		return errors.New("expected auth login, auth status, or auth logout")
	}
	switch args[0] {
	case "login":
		flags := flag.NewFlagSet("auth login", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		baseURL := flags.String("url", cfg.BaseURL, "Rivergate API origin")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New("usage: rivergate auth login [--url ORIGIN] < token-from-stdin")
		}
		if *baseURL == "" {
			*baseURL = "http://127.0.0.1:8080"
		}
		stat, err := os.Stdin.Stat()
		if err != nil || stat.Mode()&os.ModeCharDevice != 0 {
			return errors.New("provide the one-time API token through stdin so it is not echoed; for example, pipe it from your clipboard")
		}
		tokenBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 512))
		if err != nil {
			return errors.New("read API token from stdin")
		}
		newToken := strings.TrimSpace(string(tokenBytes))
		clear(tokenBytes)
		if !validTokenFormat(newToken) {
			return errors.New("stdin did not contain a valid Rivergate API token")
		}
		if _, err := rivergate.NewClient(*baseURL, newToken); err != nil {
			return err
		}
		cfg.BaseURL = *baseURL
		cfg.Token = newToken
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Rivergate API token saved to the owner-only CLI config file.")
		return nil
	case "logout":
		cfg.Token = ""
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Local CLI credentials removed. Revoke the token in Rivergate to disable it remotely.")
		return nil
	case "status":
		client, err := newClient(cfg.BaseURL, token)
		if err != nil {
			return err
		}
		organizations, err := client.ListOrganizations(context.Background())
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "API token accepted; %d organization(s) are visible to this identity.\n", len(organizations))
		return nil
	default:
		return fmt.Errorf("unknown auth command %q", args[0])
	}
}

func runRequest(ctx context.Context, args []string, baseURL, token string) error {
	flags := flag.NewFlagSet("request", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bodyFile := flags.String("body-file", "", "read JSON request body from a file; use - for stdin")
	if err := flags.Parse(args); err != nil || flags.NArg() != 2 {
		return errors.New("usage: rivergate request [--body-file FILE] METHOD /api/v1/path")
	}
	method := strings.ToUpper(flags.Arg(0))
	if method != "GET" && method != "POST" && method != "PUT" && method != "DELETE" {
		return errors.New("method must be GET, POST, PUT, or DELETE")
	}
	var body any
	if *bodyFile != "" {
		var source io.Reader
		if *bodyFile == "-" {
			source = os.Stdin
		} else {
			file, err := os.Open(*bodyFile)
			if err != nil {
				return errors.New("could not open JSON request body")
			}
			defer file.Close()
			source = file
		}
		data, err := io.ReadAll(io.LimitReader(source, maxRequestBody+1))
		if err != nil || len(data) > maxRequestBody {
			return errors.New("could not read JSON request body (maximum 6 MiB)")
		}
		var decoded json.RawMessage
		if json.Unmarshal(data, &decoded) != nil {
			return errors.New("request body must be valid JSON")
		}
		body = decoded
	} else if method == "POST" || method == "PUT" {
		return errors.New("mutating requests require --body-file; use --body-file - to read JSON from stdin")
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	var output json.RawMessage
	if err := client.Do(ctx, method, flags.Arg(1), body, &output); err != nil {
		return err
	}
	if len(output) != 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, output, "", "  "); err != nil {
			return errors.New("could not format API response")
		}
		fmt.Fprintln(os.Stdout, pretty.String())
	}
	return nil
}

func runSecret(ctx context.Context, args []string, baseURL, token string) error {
	if len(args) > 0 && args[0] == "list" {
		if len(args) < 4 || len(args) > 6 {
			return errors.New("usage: rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]")
		}
		cursor := ""
		if len(args) >= 5 {
			cursor = args[4]
		}
		limit := 0
		if len(args) == 6 {
			parsed, err := strconv.Atoi(args[5])
			if err != nil || parsed < 1 || parsed > 100 {
				return errors.New("limit must be an integer from 1 to 100")
			}
			limit = parsed
		}
		client, err := newClient(baseURL, token)
		if err != nil {
			return err
		}
		page, err := client.ListSecrets(ctx, args[1], args[2], args[3], cursor, limit)
		if err != nil {
			return err
		}
		return printJSON(page)
	}
	if len(args) < 1 || args[0] != "get" || (len(args) != 5 && len(args) != 6) {
		return errors.New("usage: rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]\n       rivergate secret get ORG PROJECT ENVIRONMENT SECRET [VERSION]")
	}
	version := 0
	if len(args) == 6 {
		parsed, err := strconv.Atoi(args[5])
		if err != nil || parsed < 1 {
			return errors.New("version must be a positive integer")
		}
		version = parsed
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	value, err := client.GetSecretValue(ctx, args[1], args[2], args[3], args[4], version)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, value)
	return err
}

func runCollection(ctx context.Context, kind string, args []string, baseURL, token string) error {
	if len(args) == 0 || args[0] != "list" {
		return fmt.Errorf("usage: rivergate %s list [PARENT_ID ...]", kind)
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	switch kind {
	case "org":
		if len(args) != 1 {
			return errors.New("usage: rivergate org list")
		}
		items, err := client.ListOrganizations(ctx)
		if err != nil {
			return err
		}
		return printJSON(items)
	case "project":
		if len(args) != 2 {
			return errors.New("usage: rivergate project list ORG_ID")
		}
		items, err := client.ListProjects(ctx, args[1])
		if err != nil {
			return err
		}
		return printJSON(items)
	case "environment":
		if len(args) != 3 {
			return errors.New("usage: rivergate environment list ORG_ID PROJECT_ID")
		}
		items, err := client.ListEnvironments(ctx, args[1], args[2])
		if err != nil {
			return err
		}
		return printJSON(items)
	default:
		return errors.New("unsupported collection")
	}
}

func printJSON(value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return errors.New("could not format command result")
	}
	_, err = fmt.Fprintln(os.Stdout, string(data))
	return err
}

func newClient(baseURL, token string) (*rivergate.Client, error) {
	if token == "" {
		cfg, err := readConfig()
		if err != nil {
			return nil, err
		}
		token = cfg.Token
	}
	if token == "" {
		return nil, errors.New("no API token is configured; run rivergate auth login or set RIVERGATE_TOKEN")
	}
	return rivergate.NewClient(baseURL, token)
}

func readConfig() (config, error) {
	path, err := configPath()
	if err != nil {
		return config{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return config{}, nil
	}
	if err != nil {
		return config{}, errors.New("read Rivergate CLI config")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return config{}, errors.New("Rivergate CLI config must be owner-only (mode 0600)")
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return config{}, errors.New("Rivergate CLI config is invalid")
	}
	return cfg, nil
}

func writeConfig(cfg config) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return errors.New("create owner-only Rivergate CLI config directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return errors.New("secure Rivergate CLI config directory")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return errors.New("encode Rivergate CLI config")
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(directory, ".config-*")
	if err != nil {
		return errors.New("create temporary Rivergate CLI config")
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return errors.New("secure Rivergate CLI config")
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return errors.New("write Rivergate CLI config")
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return errors.New("sync Rivergate CLI config")
	}
	if err := temporary.Close(); err != nil {
		return errors.New("close Rivergate CLI config")
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return errors.New("install Rivergate CLI config")
	}
	return nil
}

func configPath() (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("find user config directory")
	}
	return filepath.Join(directory, "rivergate", "config.json"), nil
}

func validTokenFormat(token string) bool {
	if !strings.HasPrefix(token, "rg_pat_") || len(token) != len("rg_pat_")+43 {
		return false
	}
	for _, r := range strings.TrimPrefix(token, "rg_pat_") {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func usage() {
	fmt.Fprintln(os.Stdout, `Rivergate CLI

Usage:
  rivergate auth login [--url ORIGIN] < token-from-stdin
  rivergate auth status
  rivergate auth logout
  rivergate org list
  rivergate project list ORG_ID
  rivergate environment list ORG_ID PROJECT_ID
  rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]
  rivergate request [--body-file FILE] METHOD /api/v1/path
  rivergate secret get ORG PROJECT ENVIRONMENT SECRET [VERSION]

RIVERGATE_URL and RIVERGATE_TOKEN override saved CLI configuration.`)
}
