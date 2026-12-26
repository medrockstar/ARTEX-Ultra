# AD / Infra offensive tooling

Layer added on top of the base pentest arsenal (see Dockerfile). All tools are
installed on Debian bookworm — **no Kali repositories**, no cross-distro pip,
so libc/openssl of the base image are never touched.

| Tool | Source | Binary | Smoke test at build |
|---|---|---|---|
| Metasploit Framework | rapid7 omnibus wrapper (`apt.metasploit.com` dedicated repo, bundled ruby) | `msfconsole`, `msfvenom` | `--version` |
| netexec (nxc, CME successor) | pipx (PyPI) | `nxc` | `--version` |
| Certipy (AD CS attacks) | pipx (`certipy-ad`) | `certipy` | `--help` |
| BloodHound CE collector | pipx (`bloodhound-ce-python`) | `bloodhound-python` | `--help` |
| enum4linux-ng | pipx (`enum4linux-ng`) | `enum4linux-ng` | `--help` |
| Responder (LLMNR/NBT-NS) | github.com/lgandx/Responder → `/opt/Responder` | `responder` (symlink) | `--help` |
| PEASS | linpeas.sh + winPEAS (prebuilt releases) → `/opt/peass` | `linpeas.sh`, winPEAS exes | `-h` / syntax check |

pipx envs live in `/root/.local/bin` (added to `PATH` via Dockerfile `ENV`,
inherited by agent workers through `start.sh`).

## Notes

- Metasploit (~250 MB) is the largest addition; it uses its own apt repo +
  bundled Ruby, isolated from bookworm packages.
- If a release URL dies (PEASS), the build fails loudly instead of shipping a
  broken image — every layer has a verification step.
- Bookworm's `enum4linux` (perl, unmaintained) is not installed; the
  maintained `enum4linux-ng` replaces it.
