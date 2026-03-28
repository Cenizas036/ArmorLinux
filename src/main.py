"""ArmorLinux CLI."""
import click, json

@click.group()
def cli():
    """ArmorLinux — Server Hardening Tool"""
    pass

@cli.command()
@click.option("--level", default=1, type=click.Choice(["1", "2"]), help="CIS benchmark level")
def audit(level):
    """Audit system security posture."""
    from .auditors.cis_auditor import CISAuditor, SecurityScorer
    auditor = CISAuditor()
    checks = auditor.audit(level=int(level))
    scorer = SecurityScorer()
    result = scorer.score(checks)
    click.echo(f"\n🔒 ArmorLinux Security Audit (CIS Level {level})")
    click.echo(f"{'='*50}")
    click.echo(f"Score: {result['score']:.0f}/100 (Grade: {result['grade']})")
    click.echo(f"Passed: {result['passed']} | Failed: {result['failed']} | Warnings: {result['warnings']}")
    for check in checks:
        icon = "✅" if check.status.value == "pass" else "❌" if check.status.value == "fail" else "⚠️"
        click.echo(f"  {icon} [{check.id}] {check.title}")

@cli.command(name="harden-ssh")
@click.option("--dry-run", is_flag=True)
def harden_ssh(dry_run):
    """Harden SSH configuration."""
    click.echo("🔐 Hardening SSH...")
    if dry_run:
        click.echo("  [DRY RUN] Would set: PermitRootLogin no")

@cli.command()
@click.option("--format", "fmt", type=click.Choice(["text", "html", "json"]), default="text")
@click.option("--output", "-o", default=None)
def report(fmt, output):
    """Generate compliance report."""
    click.echo("📊 Generating report...")

if __name__ == "__main__":
    cli()
