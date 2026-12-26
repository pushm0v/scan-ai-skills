# scan-ai-skills

Scan a folder of AI agent skills (`SKILL.md` folders) for malicious or suspicious ones.

1. **Static scan.** Looks for download-and-run commands, reverse shells, credential access, data upload, hidden or
   encoded text, persistence, links that lead outside the skill, and more. It never runs skill code.
2. **JFrog lists.** Compares each skill's install source, file hashes and links with JFrog's lists of the
   LeaderboardCoup campaign on skills.sh.
3. **AI review (optional).** `claude -p` reads a copy of each skill with read-only tools: no shell, no web, no writes.

## Requirements

- Python 3.9 or later, no packages. Windows, macOS or Linux.
- `curl` for `--update-jfrog` (part of Windows 10 and later, and of macOS).
- For the AI review: [Claude Code](https://claude.com/claude-code), and the
  [security-audit skill](https://github.com/cloudflare/security-audit-skill) in `~/.claude/skills/security-audit`
  (or name its folder with `--audit-skill`).

## Use

```sh
./scan_skills.py --update-jfrog           # download the JFrog lists; do this first
./scan_skills.py --ai off                 # static scan of ~/.claude/skills: offline and free
./scan_skills.py --ai flagged             # AI review of the flagged skills only
./scan_skills.py                          # AI review of every skill
./scan_skills.py path/to/skills --ai off  # another folder
```

On Windows, start it with Python: `python scan_skills.py --ai off`. Turn on
[long paths](https://learn.microsoft.com/windows/win32/fileio/maximum-file-path-limitation) if the report says that
files could not be read.

The AI review sends skill contents to Claude through your own account and costs money: at most $2 for each skill by
default (`--max-usd`). Reports go to `skill-scan-reports/`. They hold local paths and the names of your skills, so
look before you share one.

## Verdicts

| Verdict | Meaning |
|---|---|
| MALICIOUS | The AI review found harmful intent, or a hash or install source is known to be malicious |
| SUSPICIOUS | Strong indicators: do not use the skill before a person has looked |
| INCOMPLETE | The AI review failed, so there is no conclusion |
| REVIEW | Weaker indicators, or a critical one that the AI review explained |
| CLEAN | Nothing found |

Exit code: 0 for no serious result, 1 for MALICIOUS or SUSPICIOUS, 2 for a usage error or INCOMPLETE.

## Limits

- **CLEAN is not proof that a skill is safe.** Static rules miss hostile instructions written in plain language; the
  AI review is there for those, and it can be wrong too.
- Static findings are pattern matches. Security documentation and setup guides often trigger them.
- A name in common with a campaign skill is only a note, because the fakes copied popular names.
- Compiled programs, archives and files over 20 MB are reported, not inspected.

## Tests

```sh
python3 test_scan_skills.py
```

## References

- Snyk: [LeaderboardCoup on skills.sh](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/)
- JFrog Security Research lists: [GitHub skills](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv),
  [surge.sh skills](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-windows-infostealer-campaign-skills.csv)
