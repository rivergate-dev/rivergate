package keyprovider

import (
	"context"
	"errors"
	"strings"

	"github.com/rivergate-dev/rivergate/internal/platform/config"
)

// LoadConfigured loads the selected root wrapping provider and returns its cleanup function.
func LoadConfigured(ctx context.Context, cfg config.Config) (Provider, func(), error) {
	switch strings.ToLower(strings.TrimSpace(cfg.RootKeyProvider)) {
	case "", "local":
		local, err := LoadLocalKeyring(cfg.RootKeyDir)
		if err != nil {
			return nil, nil, err
		}
		return local, local.Close, nil
	case "aws", "gcp", "google", "azure", "azure-key-vault":
		retained := make([]Reference, 0, len(cfg.RootKMSRetainedKeys))
		for _, ref := range cfg.RootKMSRetainedKeys {
			retained = append(retained, Reference{ID: ref.ID, Version: ref.Version})
		}
		cloud, err := NewCloudKeyProvider(ctx, CloudConfig{Provider: cfg.RootKeyProvider,
			KeyID: cfg.RootKMSKeyID, KeyVersion: cfg.RootKMSKeyVersion,
			AWSRegion: cfg.RootKMSAWSRegion, RetainedKeys: retained})
		if err != nil {
			return nil, nil, err
		}
		return cloud, cloud.Close, nil
	default:
		return nil, nil, errors.New("unsupported root key provider")
	}
}
