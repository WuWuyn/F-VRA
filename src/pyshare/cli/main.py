import typer
from pyshare.cli.commands import eval as eval_cmd

app = typer.Typer(
    name="pyshare",
    help="F-VRA localization runs (RQ2); the reachability evaluation (RQ1) lives in evaluation/",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

app.add_typer(eval_cmd.app, name="eval")

if __name__ == "__main__":
    app()
