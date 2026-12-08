// Package registry constructs the dynamic credential adapters supported by ANUBIS.
package registry

import (
	"errors"

	dynamiccredentials "github.com/rivergate-dev/rivergate/internal/anubis/dynamic"
	postgrescredentials "github.com/rivergate-dev/rivergate/internal/anubis/dynamic/postgres"
	rediscredentials "github.com/rivergate-dev/rivergate/internal/anubis/dynamic/redis"
)

func New(config dynamiccredentials.ProviderConfig) (dynamiccredentials.Provider, error) {
	switch config.Type {
	case "postgresql":
		return postgrescredentials.New(postgrescredentials.Config{DSN: config.DSN,
			AllowInsecureDevelopment: config.AllowInsecureDevelopment, AllowedTargets: config.AllowedTargets})
	case "redis":
		redisConfig, err := rediscredentials.ParseConfig(config.DSN)
		if err != nil {
			return nil, err
		}
		return rediscredentials.New(redisConfig, config.AllowInsecureDevelopment, config.AllowedTargets)
	default:
		return nil, errors.New("unsupported dynamic credential provider type")
	}
}
