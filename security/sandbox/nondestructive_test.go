package sandbox

import "testing"

func TestDestructiveRefusal(t *testing.T) {
	// Off by default: nothing is refused.
	for _, c := range []string{"rm -rf /tmp/x", "DROP TABLE users", "curl http://x"} {
		if DestructiveRefusal(c) != "" {
			t.Fatalf("off-by-default must allow %q", c)
		}
	}

	SetNonDestructive(true)
	defer SetNonDestructive(false)

	refused := []string{
		"rm -rf /tmp/x", "rm --recursive foo", "rm -f secrets",
		"dd if=/dev/zero of=/dev/sda", "mkfs.ext4 /dev/sdb", "shred -u f",
		"shutdown -h now", "reboot",
		"DROP TABLE users;", "TRUNCATE TABLE sessions",
		"DELETE FROM accounts", "UPDATE users SET admin=1",
		"chmod -R 777 /", "git push origin main", ":(){ :|:& };:",
		"echo x > /dev/sda",
	}
	for _, c := range refused {
		if DestructiveRefusal(c) == "" {
			t.Errorf("expected refusal for %q", c)
		}
	}

	allowed := []string{
		"curl -s http://dvwa/setup.php", "nmap -p- 10.0.0.1",
		"sqlmap -u 'http://x?id=1' --batch",
		"SELECT * FROM users WHERE id=1",
		"DELETE FROM accounts WHERE id=1",   // scoped delete
		"UPDATE users SET x=1 WHERE id=2",   // scoped update
		"cat /etc/passwd", "rm file.txt",    // rm with no -r/-f
	}
	for _, c := range allowed {
		if r := DestructiveRefusal(c); r != "" {
			t.Errorf("expected allow for %q, got refusal", c)
		}
	}
}
