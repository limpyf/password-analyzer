import argparse
import getpass
import sys

from rich.console import Console
from rich.panel import Panel

from analyzer import (
    BAD,
    COMPROMISED,
    GOOD,
    INFO,
    MODERATE,
    STRONG,
    WARN,
    WEAK,
    Report,
    analyze,
    check_leaks,
)

console = Console()

BANNER = r"""
[bold cyan]
 _     _                        __
| |   (_)_ __ ___  _ __  _   _ / _|
| |   | | '_ ` _ \| '_ \| | | | |_
| |___| | | | | | | |_) | |_| |  _|
|_____|_|_| |_| |_| .__/ \__, |_|
                  |_|    |___/
[/bold cyan]
"""

LEVEL_COLORS = {BAD: "red", WARN: "yellow", GOOD: "green", INFO: "dim"}
VERDICT_COLORS = {COMPROMISED: "red", WEAK: "red", MODERATE: "yellow", STRONG: "green"}


def build_panel(report: Report) -> Panel:
    color = VERDICT_COLORS[report.verdict]
    if report.verdict == COMPROMISED:
        headline = "Verdict: COMPROMISED - never use this password"
    else:
        headline = "Verdict: {} ({}/100)".format(report.verdict, report.score)

    lines = [
        "[{0}]{1}[/{0}]".format(LEVEL_COLORS[level], text)
        for level, text in report.feedback
    ]
    body = (
        "[bold {0}]{1}[/bold {0}]\n\n".format(color, headline)
        + "\n".join(lines)
        + "\n\n[italic]Entropy: {} bits (naive estimate: {} bits)[/italic]".format(
            report.entropy, report.naive_entropy
        )
    )
    return Panel(body, title="Analysis Result", border_style=color)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(
        description="Analyze password strength and check it against known leaks."
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="do not query Have I Been Pwned; use only the local list of common passwords",
    )
    args = parser.parse_args(argv)

    console.print(BANNER)

    try:
        password = getpass.getpass(prompt="Enter password (hidden): ")
    except (KeyboardInterrupt, EOFError):
        console.print("\n[red]Aborted.[/red]")
        sys.exit(1)

    if not password:
        console.print("[red]Password cannot be empty![/red]")
        sys.exit(1)

    if args.offline:
        leak = check_leaks(password, offline=True)
    else:
        with console.status("[cyan]Checking Have I Been Pwned...[/cyan]"):
            leak = check_leaks(password)

    console.print(build_panel(analyze(password, leak)))


if __name__ == "__main__":
    main()
