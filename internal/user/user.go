package user

import (
	"time"

	"github.com/zaugol/GoMTProxy/pkg/secret"
)

type User struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Secret    secret.Secret `json:"-"`
	SecretHex string        `json:"secret"`
	CreatedAt time.Time     `json:"created_at"`
	Enabled   bool          `json:"enabled"`
}
