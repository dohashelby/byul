"""CLI contracts shared by the Kubernetes observation collectors."""

from argparse import ArgumentParser
from pathlib import Path


def add_snapshot_output(parser: ArgumentParser) -> None:
    parser.add_argument("--output", type=Path, required=True)


def add_reader_group(parser: ArgumentParser) -> None:
    parser.add_argument("--reader-group", type=int)


def add_watched_policies(parser: ArgumentParser) -> None:
    parser.add_argument("--policy", action="append", required=True)


def add_watch_mode(parser: ArgumentParser) -> None:
    parser.add_argument("--watch", action="store_true")


def add_poll_interval(parser: ArgumentParser, *, default: float = 5) -> None:
    parser.add_argument("--interval", type=float, default=default)



def add_observation_scope(parser: ArgumentParser) -> None:
    """Label observations with the same environment and run identifiers."""
    parser.add_argument("--environment", metavar="NAME")
    parser.add_argument("--run-id", metavar="ID")



def add_snapshot_reader_gid(parser: ArgumentParser) -> None:
    """Declare the group granted read access to a host-published snapshot."""
    parser.add_argument("--reader-gid", type=int, required=True)


def add_once_mode(parser: ArgumentParser) -> None:
    parser.add_argument("--once", action="store_true")


def add_runtime_data_dir(parser: ArgumentParser, *, required: bool = False, metavar: str = "PATH") -> None:
    """Select the Runtime data directory holding requests and observations."""
    parser.add_argument("--data-dir", required=required, metavar=metavar)
