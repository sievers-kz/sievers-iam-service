package configuration

import (
	"net"
	"net/url"
)

func (c PostgresConfig) DatabaseURL() string {
	return c.buildURL("postgres")
}

func (c PostgresConfig) MigrateURL() string {
	return c.buildURL("pgx5")
}

func (c PostgresConfig) buildURL(scheme string) string {
	u := url.URL{
		Scheme: scheme,
		User:   url.UserPassword(c.User, c.Password),
		Host:   net.JoinHostPort(c.Host, c.Port),
		Path:   c.Name,
	}
	return u.String()
}
