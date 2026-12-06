import argparse
import sys

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User


def main() -> None:
    parser = argparse.ArgumentParser(description="AuthShield administrative utilities")
    parser.add_argument("command", choices=["promote-admin"])
    parser.add_argument("email", help="Email address of an already-registered account")
    args = parser.parse_args()

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == args.email.lower()))
        if user is None:
            parser.error("No registered account matches that email")
        user.role = "admin"
        db.commit()
        print(f"Granted admin role to {user.email}")


if __name__ == "__main__":
    main()
