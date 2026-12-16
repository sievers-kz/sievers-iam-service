set dotenv-load

COMPOSE := "docker compose -f docker-compose.yaml"

genbloom input:
    go run ./cmd/bloomgen -in "{{input}}" -out "{{env_var('BLOOM_PATH')}}"

migrate direction:
    go run ./cmd/migrate {{direction}}

psql:
    {{COMPOSE}} exec postgres psql -U $POSTGRES_USER -d $POSTGRES_NAME