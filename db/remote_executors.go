// Package db — remote_executors: SSH command executors (Kali/Parrot pentest
// boxes, C2 jump hosts, dedicated attack VMs). The agent's Bash tool routes
// commands to these hosts instead of the local sandbox. Credentials are sealed
// with the secretbox key like every other stored credential.
package db

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/security/secretbox"
)

// RemoteExecutor is one SSH host the agent can drive.
type RemoteExecutor struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	// Auth holds the sealed password (empty when KeyPath is used). Never
	// serialized back to the API in plaintext — list endpoints return
	// has_password instead.
	Auth     string `json:"-"`
	KeyPath  string `json:"-"`
	HasKey   bool   `json:"has_key"`
	HasAuth  bool   `json:"has_auth"`
	Platform string `json:"platform"` // kali|parrot|ubuntu|generic (informational, drives skill hints)
	Enabled  bool   `json:"enabled"`
}

const (
	// MaxRemoteExecutors caps the number of configured SSH hosts — these are
	// privileged attack boxes; a hard ceiling keeps the blast radius bounded.
	MaxRemoteExecutors = 16
)

// ErrExecutorNotFound, ErrExecutorLimit, ErrExecutorInvalid are the validation
// errors surfaced by the executor CRUD.
var (
	ErrExecutorNotFound = errors.New("remote executor not found")
	ErrExecutorLimit    = errors.New("remote executor limit reached")
	ErrExecutorInvalid  = errors.New("invalid remote executor configuration")
)

// RemoteExecutors lists every configured SSH host (credentials stay sealed).
func (d *DB) RemoteExecutors() ([]*RemoteExecutor, error) {
	rows, err := d.Query(`SELECT id,name,host,port,username,auth,COALESCE(key_path,''),platform,enabled FROM remote_executors ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RemoteExecutor
	for rows.Next() {
		var e RemoteExecutor
		var auth, keyPath string
		if err := rows.Scan(&e.ID, &e.Name, &e.Host, &e.Port, &e.Username, &auth, &keyPath, &e.Platform, &e.Enabled); err != nil {
			return nil, err
		}
		e.Auth, e.KeyPath, e.HasKey, e.HasAuth = auth, keyPath, keyPath != "", auth != ""
		out = append(out, &e)
	}
	return out, rows.Err()
}

// GetRemoteExecutor fetches one executor with its sealed credential.
func (d *DB) GetRemoteExecutor(id int64) (*RemoteExecutor, error) {
	var e RemoteExecutor
	var auth, keyPath string
	err := d.QueryRow(`SELECT id,name,host,port,username,auth,COALESCE(key_path,''),platform,enabled FROM remote_executors WHERE id=$1`, id).
		Scan(&e.ID, &e.Name, &e.Host, &e.Port, &e.Username, &auth, &keyPath, &e.Platform, &e.Enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExecutorNotFound
	}
	if err != nil {
		return nil, err
	}
	e.Auth, e.KeyPath, e.HasKey, e.HasAuth = auth, keyPath, keyPath != "", auth != ""
	return &e, nil
}

// SaveRemoteExecutor inserts (ID=0) or updates an executor. auth may be:
// empty (keep existing), a plaintext secret (sealed here), or an already-sealed
// value written back untouched. keyPath is stored in clear (a path is not a
// secret; the key file itself lives on the server host).
func (d *DB) SaveRemoteExecutor(e *RemoteExecutor, auth, keyPath string) (int64, error) {
	e.Name = strings.TrimSpace(e.Name)
	e.Host = strings.TrimSpace(e.Host)
	if e.Name == "" || e.Host == "" || e.Username == "" {
		return 0, ErrExecutorInvalid
	}
	if e.Port <= 0 || e.Port > 65535 {
		e.Port = 22
	}
	if e.Platform == "" {
		e.Platform = "generic"
	}
	if e.ID == 0 {
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM remote_executors`).Scan(&count); err != nil {
			return 0, err
		}
		if count >= MaxRemoteExecutors {
			return 0, ErrExecutorLimit
		}
		sealed := auth
		if auth != "" && !secretbox.IsSealed(auth) {
			var err error
			if sealed, err = d.SealSecret(auth); err != nil {
				return 0, err
			}
		}
		if sealed == "" && keyPath == "" {
			return 0, ErrExecutorInvalid
		}
		return d.insertExecutor(e, sealed, keyPath)
	}
	// Update: only touch the credential when a new one is supplied.
	if auth != "" && !secretbox.IsSealed(auth) {
		var err error
		if auth, err = d.SealSecret(auth); err != nil {
			return 0, err
		}
	}
	return d.updateExecutor(e, auth, keyPath)
}

func (d *DB) insertExecutor(e *RemoteExecutor, sealedAuth, keyPath string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO remote_executors(name,host,port,username,auth,key_path,platform,enabled) VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),$7,$8) RETURNING id`,
		e.Name, e.Host, e.Port, e.Username, sealedAuth, keyPath, e.Platform, e.Enabled).Scan(&id)
	return id, err
}

func (d *DB) updateExecutor(e *RemoteExecutor, sealedAuth, keyPath string) (int64, error) {
	if sealedAuth == "" {
		_, err := d.Exec(`UPDATE remote_executors SET name=$1,host=$2,port=$3,username=$4,key_path=CASE WHEN $6<>'' THEN $6 ELSE key_path END,platform=$7,enabled=$8 WHERE id=$5`,
			e.Name, e.Host, e.Port, e.Username, e.ID, keyPath, e.Platform, e.Enabled)
		return e.ID, err
	}
	_, err := d.Exec(`UPDATE remote_executors SET name=$1,host=$2,port=$3,username=$4,auth=NULLIF($6,''),key_path=CASE WHEN $7<>'' THEN $7 ELSE key_path END,platform=$8,enabled=$9 WHERE id=$5`,
		e.Name, e.Host, e.Port, e.Username, e.ID, sealedAuth, keyPath, e.Platform, e.Enabled)
	return e.ID, err
}

// DeleteRemoteExecutor removes a host configuration.
func (d *DB) DeleteRemoteExecutor(id int64) error {
	tag, err := d.Exec(`DELETE FROM remote_executors WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return ErrExecutorNotFound
	}
	return nil
}

// OpenRemoteExecutorAuth decrypts the stored credential for a dial. Plaintext
// values (legacy rows / no secretbox key) pass through.
func (d *DB) OpenRemoteExecutorAuth(stored string) (string, error) {
	if !secretbox.IsSealed(stored) {
		return stored, nil
	}
	return d.OpenSecret(stored)
}
