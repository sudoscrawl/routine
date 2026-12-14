from typing import Annotated
import typer
from rich.console import Console
from routine import __version__


app = typer.Typer()

console = Console()


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context, version: Annotated[bool, typer.Option("--version", "-v", help="Show version information", is_eager=False)] = False):
    
    if version:
        typer.echo(f"routine-cli version: {__version__}")
        raise typer.Exit()


    if ctx.invoked_subcommand is None:
        console.print("[bold red]No command provided. Use --help for available commands.[/bold red]")
