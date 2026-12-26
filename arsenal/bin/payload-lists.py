#!/usr/bin/env python3
"""Generate targeted wordlists for pentest engagement (stdlib-only).

Usage:
    payload-lists.py <mode> [options]

Modes:
    usernames   --company Acme [--pattern '{first}.{last}'] [-n 200]
                  Generate plausible corporate usernames from first/last name lists.
    params      [--levels N]
                  Parameter-name fuzzing list (API/web param discovery).
    subdomains  --company Acme [--env prod|dev|all]
                  Internal subdomain guesses (intranet, git, jenkins, vpn, ...).
    paths       [--level 1|2|3]
                  Web path guesses, tiered depth (admin panels, backups, configs).

All lists are ordered (most-likely first) and deduplicated. Output goes to
stdout, one entry per line, so it can be piped into ffuf/gobuster/hydra:
    payload-lists.py paths --level 2 > /tmp/paths.txt
"""

import argparse
import itertools
import sys

# Common corporate first names (short, western-oriented seed set)
FIRST = ["john", "jane", "mike", "michael", "sarah", "david", "chris", "anna",
         "peter", "paul", "laura", "tom", "thomas", "emma", "alex", "james",
         "marie", "lucas", "nina", "eric", "julia", "marc", "kate", "olivier",
         "sophie", "yann", "lea", "hugo", "clement", "alice"]
LAST = ["smith", "johnson", "brown", "davis", "wilson", "miller", "taylor",
        "anderson", "martin", "lee", "clark", "lewis", "walker", "hall",
        "young", "king", "wright", "scott", "green", "baker", "adams",
        "nelson", "hill", "moore", "dubois", "moreau", "laurent", "girard",
        "petit", "roux"]
SEPARATORS = [".", "_", "-", ""]

USERNAME_PATTERNS = {
    "standard": "{first}.{last}",
    "underscore": "{first}_{last}",
    "dash": "{first}-{last}",
    "concat": "{first}{last}",
    "f-init": "{f}.{last}",
    "f-init_": "{f}_{last}",
    "l-init": "{first}.{l}",
    "l-init-": "{first}-{l}",
    "first-only": "{first}",
    "last-only": "{last}",
    "f-last": "{f}{last}",
}

# Tiered web paths (level 1 = highest value)
PATHS_L1 = ["admin", "login", "logout", "register", "signup", "api", "wp-admin",
            "wp-login.php", "administrator", "dashboard", "panel", "cpanel",
            "manager", "user", "users", "account", "profile", "config",
            "backup", "backups", "db", "sql", "install", "setup", "phpmyadmin",
            "adminer", "console", "shell", "upload", "uploads", "files",
            "docs", "doc", "swagger", "api-docs", "graphql", "actuator",
            "env", ".env", ".git", ".svn", ".DS_Store", "robots.txt",
            "sitemap.xml", "security.txt", "crossdomain.xml", "clientaccesspolicy.xml",
            "composer.json", "package.json", "web.config", "Web.config",
            "debug", "status", "health", "metrics", "info", "version",
            "test", "tmp", "temp", "logs", "log", "dump", "dumps", "old",
            "new", "dev", "beta", "staging", "test-env", "internal", "secret"]
PATHS_L2 = ["app", "apps", "assets", "static", "public", "private", "data",
            "conf", "configs", "settings", "system", "core", "lib", "libs",
            "vendor", "node_modules", "storage", "cache", "session", "sessions",
            "tokens", "keys", "cert", "certs", "pki", "ca", "crm", "erp",
            "git", "svn", "hg", "jenkins", "jira", "confluence", "grafana",
            "prometheus", "kibana", "elastic", "elasticsearch", "rabbitmq",
            "redis", "mongo", "mysql", "postgres", "oracle", "tomcat",
            "jboss", "wildfly", "weblogic", "websphere", "iisstart.htm",
            "server-status", "server-info", "phpinfo.php", "info.php",
            "admin.php", "login.php", "index.php.bak", "wp-content",
            "wp-includes", "xmlrpc.php", "readme.html", "license.txt",
            "changelog", "CHANGELOG.md", "README.md", "TODO", "todo",
            "staff", "employee", "employees", "hr", "intranet", "portal",
            "vpn", "mail", "email", "smtp", "pop", "imap", "webmail",
            "owa", "exchange", "sso", "auth", "oauth", "oauth2", "saml",
            "token", "jwt", "reset", "password", "forgot", "recover"]
PATHS_L3 = ["a", "b", "c", "x", "y", "z", "temp1", "temp2", "tmp1", "test1",
            "test2", "v1", "v2", "v3", "api/v1", "api/v2", "api/v3",
            "internal-api", "admin-api", "backup.sql", "dump.sql", "db.sql",
            "database.sql", "site.sql", "users.sql", "config.yml",
            "config.yaml", "config.ini", "settings.py", "app.py", "main.py",
            "server.js", "app.js", "index.js", ".htaccess", ".htpasswd",
            "docker-compose.yml", "Dockerfile", "Makefile", "go.mod",
            "requirements.txt", "pom.xml", "build.gradle", "Gemfile",
            "jenkinsfile", ".gitignore", ".npmrc", ".ssh", ".bashrc",
            "id_rsa", "id_rsa.pub", "authorized_keys", "known_hosts",
            "credentials", "secrets", "keys.json", "service-account.json",
            "flag", "flags", "flag.txt", "root.txt", "user.txt", "notes",
            "todo.txt", "notes.txt", "old-site", "old_backup", "site-old",
            "www-old", "archive", "archives", "bak", "bck", "orig", "orig."]

PARAMS_COMMON = ["id", "user", "username", "name", "email", "password", "pass",
                 "token", "key", "secret", "auth", "session", "sid", "uid",
                 "page", "limit", "offset", "sort", "order", "q", "query",
                 "search", "filter", "type", "action", "cmd", "command",
                 "exec", "run", "file", "path", "url", "uri", "redirect",
                 "redirect_uri", "next", "return", "returnTo", "callback",
                 "cb", "dest", "target", "host", "server", "port", "ip",
                 "lang", "locale", "theme", "template", "page_id", "page_id",
                 "item", "item_id", "product", "product_id", "order",
                 "order_id", "cart", "cart_id", "amount", "price", "qty",
                 "admin", "debug", "test", "preview", "print", "download",
                 "export", "import", "upload", "file_path", "filename",
                 "content", "body", "message", "text", "comment", "note",
                 "title", "desc", "description", "role", "group", "org",
                 "company", "account", "account_id", "tenant", "tenant_id",
                 "workspace", "project", "repo", "branch", "tag", "version",
                 "format", "output", "view", "render", "include", "module",
                 "class", "method", "func", "fn", "call", "invoke", "run",
                 "shell", "exec", "system", "eval", "code", "script", "cmd"]

SUBDOMAINS_PROD = ["www", "mail", "webmail", "smtp", "pop", "imap", "mx",
                   "mx1", "mx2", "ns1", "ns2", "ns", "vpn", "remote", "gw",
                   "gateway", "router", "firewall", "fw", "proxy", "lb",
                   "loadbalancer", "cdn", "static", "media", "assets",
                   "img", "images", "files", "download", "dl", "ftp", "sftp",
                   "api", "api2", "rest", "grpc", "graphql", "ws", "wss",
                   "sso", "auth", "login", "id", "identity", "oauth", "saml"]
SUBDOMAINS_DEV = ["dev", "test", "testing", "qa", "staging", "stage", "beta",
                  "alpha", "demo", "sandbox", "preprod", "pre", "uat", "sit",
                  "int", "internal", "intranet", "local", "localhost",
                  "jenkins", "ci", "git", "gitlab", "github", "svn", "hg",
                  "jira", "confluence", "wiki", "docs", "support", "help",
                  "admin", "manage", "manager", "console", "panel", "cpanel",
                  "db", "mysql", "postgres", "mongo", "redis", "cache",
                  "elastic", "kibana", "grafana", "prometheus", "rabbitmq",
                  "kafka", "zookeeper", "nexus", "artifactory", "docker",
                  "registry", "k8s", "kubernetes", "rancher", "k3s", "nomad",
                  "vault", "consul", "etcd", "kms", "secrets", "backup",
                  "nagios", "zabbix", "icinga", "splunk", "graylog", "log",
                  "logs", "monitor", "mon", "new", "old", "dev2", "test2"]

COMPANY_MODIFIERS = ["corp", "com", "io", "net", "cloud", "sso", "auth", "api",
                     "dev", "test", "staging", "prod", "internal", "secure",
                     "portal", "my", "app", "admin", "mail", "vpn", "db"]


def _dedupe(seq):
    seen = set()
    out = []
    for x in seq:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def gen_usernames(company: str, limit: int) -> list:
    """Generate plausible corporate usernames from the seed lists."""
    company = (company or "").strip().lower().replace(" ", "")
    out = []
    for first, last in itertools.product(FIRST, LAST):
        for pat in USERNAME_PATTERNS.values():
            out.append(pat.format(first=first, last=last, f=first[0], l=last[0]))
    # company-specific guesses
    if company:
        for sep in SEPARATORS:
            for suffix in ["", "1", "23", "admin", "test", "dev"]:
                out.append(f"{company}{sep}{suffix}")
                out.append(f"{company}.{sep}{suffix}")
        for mod in COMPANY_MODIFIERS:
            out.append(f"{company}.{mod}")
            out.append(f"{company}_{mod}")
    # merge with a small set of classic generic usernames
    out += ["admin", "root", "administrator", "test", "user", "guest",
            "info", "support", "sales", "contact", "service", "backup",
            "oracle", "postgres", "mysql", "ftp", "git", "jenkins", "deploy",
            "dev", "qa", "sysadmin", "svc", "service"]
    return _dedupe(out)[:limit]


def gen_paths(level: int) -> list:
    if level <= 1:
        return PATHS_L1
    if level == 2:
        return _dedupe(PATHS_L1 + PATHS_L2)
    return _dedupe(PATHS_L1 + PATHS_L2 + PATHS_L3)


def gen_subdomains(company: str, env: str) -> list:
    company = (company or "").strip().lower().replace(" ", "")
    out = []
    if env in ("prod", "all"):
        out += SUBDOMAINS_PROD
    if env in ("dev", "all"):
        out += SUBDOMAINS_DEV
    if company:
        base = list(out)
        for prefix in base:
            out.append(f"{company}-{prefix}")
            out.append(f"{company}{prefix}")
        for mod in COMPANY_MODIFIERS:
            out.append(f"{company}-{mod}")
    return _dedupe(out)


def gen_params(levels: int) -> list:
    base = list(PARAMS_COMMON)
    if levels >= 2:
        base += [f"{p}_id" for p in PARAMS_COMMON if not p.endswith("_id")]
        base += [f"id_{p}" for p in PARAMS_COMMON if not p.startswith("id_")]
    if levels >= 3:
        base += [f"{p}[]" for p in PARAMS_COMMON[:30]]
        base += [p.upper() for p in PARAMS_COMMON[:30]]
    return _dedupe(base)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate targeted pentest wordlists")
    ap.add_argument("mode", choices=["usernames", "params", "subdomains", "paths"])
    ap.add_argument("--company", default="", help="company name to seed lists")
    ap.add_argument("--pattern", help="username pattern, e.g. '{first}.{last}' or '{f}{last}'")
    ap.add_argument("--env", default="all", choices=["prod", "dev", "all"], help="subdomain environment scope")
    ap.add_argument("--level", type=int, default=1, choices=[1, 2, 3], help="path list depth")
    ap.add_argument("--levels", type=int, default=2, choices=[1, 2, 3], help="param list depth")
    ap.add_argument("-n", "--limit", type=int, default=1000, help="max usernames to emit")
    args = ap.parse_args()

    if args.mode == "usernames":
        if args.pattern:
            # custom pattern
            pat = args.pattern
            if "{first}" in pat or "{last}" in pat or "{f}" in pat or "{l}" in pat:
                entries = []
                for first, last in itertools.product(FIRST, LAST):
                    entries.append(pat.format(first=first, last=last, f=first[0], l=last[0]))
                result = _dedupe(entries)[:args.limit]
            else:
                print(f"error: --pattern must contain {{first}}, {{last}}, {{f}} or {{l}}", file=sys.stderr)
                return 2
        else:
            result = gen_usernames(args.company, args.limit)
    elif args.mode == "paths":
        result = gen_paths(args.level)
    elif args.mode == "subdomains":
        result = gen_subdomains(args.company, args.env)
    else:  # params
        result = gen_params(args.levels)

    for entry in result:
        print(entry)
    return 0


if __name__ == "__main__":
    sys.exit(main())
