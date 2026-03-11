import argparse
import hashlib
import math
import re
import sys
import time
import getpass

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, BarColumn, TextColumn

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

COMMON_PASSWORDS_HASHES = {
    hashlib.sha1("123456".encode()).hexdigest(),
    hashlib.sha1("password".encode()).hexdigest(),
    hashlib.sha1("qwerty".encode()).hexdigest(),
    hashlib.sha1("limpyf".encode()).hexdigest(),
    hashlib.sha1("admin".encode()).hexdigest(),
}

def calculate_entropy(password: str) -> float:
    """Calculate password entropy (bits)."""
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[!@#$%^&*(),.?:{}|<>]", password):
        size += 32

    if size == 0:
        return 0

    entropy = len(password) * math.log2(size)

    return round(entropy, 2)

def check_leaks(password: str) -> bool:
    """Check password against local hash database."""
    pwd_hash = hashlib.sha1(password.encode()).hexdigest()
    return pwd_hash in COMMON_PASSWORDS_HASHES

def analyze_password(password: str):
    """Main analysis logic."""
    score = 0
    feedback = []

    length = len(password)
    if length < 8:
        feedback.append("[red]Password too short[/red]")
    elif length < 12:
        score += 20
        feedback.append("[yellow]Length is acceptable, but 12+ characters are better[/yellow]")
    else:
        score += 40
        feedback.append("[green]Great length[/green]")

    if re.search(r"[a-z]", password):
        score += 10
    else:
        feedback.append("[red]No lowercase letters[/red]")

    if re.search(r"[A-Z]", password):
        score += 10
    else:
        feedback.append("[red]No uppercase letters[/red]")

    if re.search(r"\d", password):
        score += 10
    else:
        feedback.append("[red]No digits[/red]")

    if re.search(r"[!@#$%^&*(),.?:{}|<>]", password):
        score += 10
    else:
        feedback.append("[red]No special characters[/red]")

    is_leaked = check_leaks(password)
    if is_leaked:
        score = 0
        feedback.insert(0, "[bold red]CRITICAL: Password found in leaked database![/bold red]]")
    else:
        feedback.append("[green]The password was not found in the database[/green]")

    entropy = calculate_entropy(password)
    if entropy < 40:
        feedback.append(f"[red]Low entropy: {entropy} bits[/red]")
    elif entropy < 60:
        feedback.append(f"[yellow]Medium entropy: {entropy} bits[/yellow]")
    else:
        feedback.append(f"[green]High entropy: {entropy} bits[/green]")

    return score, feedback, entropy

def main():
    parser = argparse.ArgumentParser(description="Analyze passwords")
    parser.add_argument("-p", "--password", type=str, help="Password to analyze", required=False)
    args = parser.parse_args()

    console.print(BANNER)

    password = args.password
    if not password:
        console.print("[bold yellow]No password provided via arguments.[/bold yellow]")
        password = getpass.getpass(prompt="[bold yellow]Enter password (hidden): [/bold yellow]")

    if not password:
        console.print("[red]Password cannot be empty![/red]")
        sys.exit(1)

    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=40),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Analyzing...[/cyan]", total=100)
        time.sleep(0.5)
        progress.update(task, advance=100)

    score, feedback, entropy = analyze_password(password)

    if score < 40:
        color = "red"
        verdict = "WEAK"
    elif score < 80:
        color = "yellow"
        verdict = "MODERATE"
    else:
        color = "green"
        verdict = "STRONG"

    result_panel = Panel(
        f"[bold {color}]Verdict: {verdict} ({score}/100)[/bold {color}]\n\n" +
        "\n".join(feedback) +
        f"\n\n[italic]Entropy: {entropy} bits[/italic]",
        title="Analysis Result",
        border_style=color
    )

    console.print(result_panel)

    console.print(f"\n[bold {color}]Final Verdict: {verdict} ({score}/100)[/bold {color}]\n")

if __name__ == "__main__":
    main()
