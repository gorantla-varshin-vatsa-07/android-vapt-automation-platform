"""Create (or update) an assessor account with a verified e-mail address.

Run by an administrator with their own gcloud credentials (Application Default Credentials):

    gcloud auth application-default login
    python scripts/create_user.py --project YOUR_PROJECT_ID --email you@example.org

The password is read interactively and never echoed or logged. Users created this way are marked
email_verified, which the server requires (ASSESS_REQUIRE_EMAIL_VERIFIED=true) so that nobody can
self-register an allow-listed address they do not own. Also add the address to ASSESS_ALLOWED_EMAILS.
"""
import argparse
import getpass

import firebase_admin
from firebase_admin import auth


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()
    password = getpass.getpass("New password (min 12 characters): ")
    if len(password) < 12:
        raise SystemExit("Password must be at least 12 characters.")
    app = firebase_admin.initialize_app(options={"projectId": args.project})
    try:
        user = auth.get_user_by_email(args.email, app=app)
        auth.update_user(user.uid, password=password, email_verified=True, app=app)
        print(f"Updated {args.email} (uid {user.uid}).")
    except auth.UserNotFoundError:
        user = auth.create_user(email=args.email, password=password, email_verified=True, app=app)
        print(f"Created {args.email} (uid {user.uid}).")


if __name__ == "__main__":
    main()
