// Package remoteexec — SSH client for remote executors (Kali/Parrot attack
// boxes). One dial per command batch, short-lived sessions, configurable
// timeouts. Credentials come pre-decrypted from the caller (db stores them
// sealed; decryption stays with the DB layer).
package remoteexec

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Client is a dial-ready SSH connection to one executor.
type Client struct {
	conn *ssh.Client
	Host string
}

// Dial connects to an executor host. auth is either a password or empty (then
// keyPath is used). Connect timeout is fixed at 10s — attack boxes are on the
// LAN or a known tunnel; longer waits just hide misconfiguration.
func Dial(ctx context.Context, host string, port int, username, auth, keyPath string) (*Client, error) {
	var signers []ssh.Signer
	if keyPath != "" {
		pem, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("read key %s: %w", keyPath, err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		if err != nil {
			return nil, fmt.Errorf("parse key %s: %w", keyPath, err)
		}
		signers = append(signers, signer)
	}
	cfg := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods(auth, signers),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // documented risk: attack boxes on trusted networks; TOFU added later
		Timeout:         10 * time.Second,
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, fmt.Errorf("dial %s:%d: %w", host, port, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, net.JoinHostPort(host, fmt.Sprintf("%d", port)), cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("handshake %s:%d: %w", host, port, err)
	}
	return &Client{conn: ssh.NewClient(c, chans, reqs), Host: host}, nil
}

func authMethods(auth string, signers []ssh.Signer) []ssh.AuthMethod {
	var methods []ssh.AuthMethod
	if len(signers) > 0 {
		methods = append(methods, ssh.PublicKeys(signers...))
	}
	if auth != "" {
		methods = append(methods, ssh.Password(auth))
		// Many pentest boxes run with keyboard-interactive PAM only.
		methods = append(methods, ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = auth
			}
			return answers, nil
		}))
	}
	return methods
}

// Run executes one command synchronously and returns combined output. A
// non-zero exit status is part of the result (like a local shell), not an
// error — infrastructure failures (dial, session open, timeout) are errors.
func (c *Client) Run(ctx context.Context, command string, timeout time.Duration) (string, error) {
	if strings.TrimSpace(command) == "" {
		return "", fmt.Errorf("command is required")
	}
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sess, err := c.conn.NewSession()
	if err != nil {
		return "", fmt.Errorf("session: %w", err)
	}
	defer sess.Close()
	// Kill the remote process when the local context expires: a context
	// deadline does not reach into the remote sshd, so we signal the channel.
	timer := time.AfterFunc(timeout, func() { _ = sess.Signal(ssh.SIGKILL); _ = sess.Close() })
	defer timer.Stop()
	done := make(chan error, 1)
	var out strings.Builder
	sess.Stdout = &out
	sess.Stderr = &out
	err = sess.Start(command)
	if err != nil {
		return "", err
	}
	go func() { done <- sess.Wait() }()
	select {
	case <-runCtx.Done():
		return out.String(), fmt.Errorf("timeout after %s", timeout)
	case err := <-done:
		return out.String(), err
	}
}

// Close terminates the connection.
func (c *Client) Close() { _ = c.conn.Close() }
