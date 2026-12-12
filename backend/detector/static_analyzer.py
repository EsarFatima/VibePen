import subprocess
import json
import os
import re
import shutil


# Files and folders that are tests, docs or examples, not the real app
EXCLUDE_PATTERNS = [
    "*.spec.ts", "*.spec.js", "*.test.ts", "*.test.js",
    "test", "tests", "__tests__", "codefixes", ".git",
    "*.md", "node_modules",
]

def get_evidence(match):
    """Read the matching line straight from the file (Semgrep hides it when not logged in)."""
    try:
        with open(match["path"], encoding="utf-8", errors="ignore") as f:
            line = f.read().splitlines()[match["start"]["line"] - 1].strip()
    except Exception:
        return "No code snippet available."

    def hide(m):
        text = m.group(0)
        inner = text[1:-1]
        if len(inner) > 6:
            return text[0] + inner[:4] + "****" + text[-1]
        return text

    # Hide most of any long text inside quotes, so we never show a full secret
    line = re.sub(r'"[^"]*"|\'[^\']*\'', hide, line)
    line = re.sub(
        r"(?i)(\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|jwt[_-]?secret|smtp[_-]?pass|supabase[_-]?key|private[_-]?key|aws[_-]?access[_-]?key[_-]?id|database[_-]?password|db[_-]?password|password|passwd|pwd)\b\s*[:=]\s*)(?![\"'])([^\s#;,]+)",
        lambda value: value.group(1) + value.group(2)[:4] + "****",
        line,
    )
    return line[:200]


def short_path(path, base_dir):
    """Show src/app.js instead of C:\\Users\\...\\temp\\src\\app.js"""
    try:
        return os.path.relpath(path, base_dir)
    except ValueError:
        return path


def _count_files(target_directory: str) -> int:
    return sum(len(files) for _root, _directories, files in os.walk(target_directory))


def analyze_directory_with_summary(target_directory: str) -> tuple[list[dict], dict[str, int | bool]]:
    """
    Scans a project directory and reports how many extracted files Semgrep analyzed.
    """
    current_dir = os.path.dirname(os.path.abspath(__file__))
    rule_path = os.path.join(current_dir, "rules.yaml")

    formatted_findings = []

    if not os.path.exists(rule_path):
        return [{"error": f"Configuration file missing at {rule_path}"}], {
            "files_scanned": 0,
            "files_not_scanned": _count_files(target_directory),
            "git_history_scanned": False,
        }

    print(f"[*] VibePen Engine running static analysis on: {target_directory}")

    if shutil.which("semgrep") is None:
        return [{"error": "Semgrep is not installed. Run: python -m pip install semgrep"}], {
            "files_scanned": 0,
            "files_not_scanned": _count_files(target_directory),
            "git_history_scanned": False,
        }

    command = [
        "semgrep",
        "scan",
        "--no-git-ignore",
        "--exclude-binary-files",
        f"--config={rule_path}",
        target_directory,
        "--json",
    ]

    for pattern in EXCLUDE_PATTERNS:
        command += ["--exclude", pattern]

    try:
        result = subprocess.run(
            command,
            cwd=target_directory,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

        if not result.stdout.strip():
            return [{"error": "Scanner returned no output."}], {
                "files_scanned": 0,
                "files_not_scanned": _count_files(target_directory),
                "git_history_scanned": False,
            }

        scan_data = json.loads(result.stdout)
        if result.returncode != 0 or scan_data.get("errors"):
            return [{"error": "Scanner execution failed."}], {
                "files_scanned": 0,
                "files_not_scanned": _count_files(target_directory),
                "git_history_scanned": False,
            }

        raw_results = scan_data.get("results", [])
        paths = scan_data.get("paths")
        scanned_paths = paths.get("scanned") if isinstance(paths, dict) else None
        if not isinstance(scanned_paths, list) or not all(isinstance(path, str) for path in scanned_paths):
            return [{"error": "Scanner returned invalid file coverage data."}], {
                "files_scanned": 0,
                "files_not_scanned": _count_files(target_directory),
                "git_history_scanned": False,
            }

        for match in raw_results:
            extra = match.get("extra", {})
            line_number = match.get("start", {}).get("line")
            # Semgrep adds a folder prefix like "detector." - keep only the rule name
            rule_id = match.get("check_id", "vulnerability_detected").split(".")[-1]

            formatted_findings.append({
                "type": rule_id,
                "title": rule_id,
                "evidence": get_evidence(match),
                "location": f"{short_path(match.get('path'), target_directory)} (Line {line_number})",
                "severity": extra.get("severity", "ERROR"),
                "message": extra.get("message", ""),
                "description": extra.get("message", "")
            })

        file_count = _count_files(target_directory)
        return formatted_findings, {
            "files_scanned": len(scanned_paths),
            "files_not_scanned": max(0, file_count - len(scanned_paths)),
            "git_history_scanned": False,
        }

    except json.JSONDecodeError:
        return [{"error": "Failed to parse backend scanning JSON matrix."}], {
            "files_scanned": 0,
            "files_not_scanned": _count_files(target_directory),
            "git_history_scanned": False,
        }
    except Exception as e:
        return [{"error": f"Scanner runtime error: {str(e)}"}], {
            "files_scanned": 0,
            "files_not_scanned": _count_files(target_directory),
            "git_history_scanned": False,
        }


def analyze_directory(target_directory: str):
    findings, _summary = analyze_directory_with_summary(target_directory)
    return findings


if __name__ == "__main__":
    current_dir = os.path.dirname(os.path.abspath(__file__))
    print("[*] Running local module self-test...")
    print(analyze_directory(current_dir))