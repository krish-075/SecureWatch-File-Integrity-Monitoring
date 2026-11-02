
from getpass import getpass

from database import (
    initialize_database,
    create_user,
    count_admin_users
)


def main():

    initialize_database()

    # Prevent accidental duplicate bootstrap accounts
    if count_admin_users() > 0:

        print("An administrator account already exists.")
        print("Use the existing account or implement an admin user-management option.")
        return

    print("\n===================================")
    print(" SECUREWATCH ADMIN ACCOUNT SETUP")
    print("===================================")

    username = input("Enter administrator username: ").strip()

    password = getpass("Enter administrator password: ")

    confirm_password = getpass("Confirm administrator password: ")

    if password != confirm_password:

        print("Passwords do not match.")
        return

    try:

        user_id = create_user(
            username=username,
            password=password,
            role="admin"
        )

        print("\nAdministrator account created!")
        print(f"User ID: {user_id}")
        print(f"Username: {username}")
        print("Role: ADMIN")

    except ValueError as error:

        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
