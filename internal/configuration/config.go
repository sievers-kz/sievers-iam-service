package configuration

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

type PostgresConfig struct {
	Host     string `env:"POSTGRES_HOST,required"`
	Port     string `env:"POSTGRES_PORT,required"`
	Name     string `env:"POSTGRES_NAME,required"`
	User     string `env:"POSTGRES_USER,required"`
	Password string `env:"POSTGRES_PASS,required"`
}

type AuthConfig struct {
	JWTPrivateKeyPath    string        `env:"JWT_PRIVATE_KEY_PATH,required"`
	JWTPublicKeyPath     string        `env:"JWT_PUBLIC_KEY_PATH,required"`
	AccessTokenLifetime  time.Duration `env:"ACCESS_TOKEN_LIFETIME" envDefault:"30m"`
	RefreshTokenLifetime time.Duration `env:"REFRESH_TOKEN_LIFETIME" envDefault:"72h"`
	BloomPath            string        `env:"BLOOM_PATH"`
}

type AppConfig struct {
	Mode     string `env:"APP_MODE" envDefault:"dev"`
	Postgres PostgresConfig
	Auth     AuthConfig
}

func Load() (AppConfig, error) {
	err := godotenv.Load(".env")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return AppConfig{}, fmt.Errorf("load .env: %w", err)
	}

	config, err := env.ParseAs[AppConfig]()
	if err != nil {
		return AppConfig{}, fmt.Errorf("parse config: %w", err)
	}

	return config, nil
}
