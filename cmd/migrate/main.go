package main

import (
	"fmt"
	"log"
	"os"

	"github.com/sievers-kz/sievers-iam-service/internal/configuration"
	"github.com/sievers-kz/sievers-iam-service/internal/infrastructure/postgres"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: migrate [up|down]")
	}

	cfg, err := configuration.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	const migrationsDir = "migrations"
	migrateURL := cfg.Postgres.MigrateURL()

	switch os.Args[1] {
	case "up":
		if err := postgres.Upgrade(migrationsDir, migrateURL); err != nil {
			log.Fatalf("upgrade failed: %v", err)
		}
		fmt.Println("migrations applied successfully")
	case "down":
		if err := postgres.Downgrade(migrationsDir, migrateURL); err != nil {
			log.Fatalf("downgrade failed: %v", err)
		}
		fmt.Println("migration rolled back successfully")
	default:
		log.Fatalf("unknown command %q: expected 'up' or 'down'", os.Args[1])
	}
}
