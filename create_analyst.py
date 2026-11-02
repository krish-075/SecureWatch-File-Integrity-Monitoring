
from getpass import getpass

from database import initialize_database, create_user


def main():

    initialize_database()

    print("\n==============================")
    print(" SECUREWATCH ANALYST SETUP")
    print("==============================")

    username = input("Enter analyst username: ").strip()

    password = getpass("Enter analyst password: ")

    confirm_password = getpass("Confirm password: ")

    if password != confirm_password:
        print("Passwords do not match.")
        return

    try:

        user_id = create_user(
            username=username,
            password=password,
            role="analyst"
        )

        print("\nAnalyst account created successfully!")
        print("User ID:", user_id)
        print("Username:", username)
        print("Role: ANALYST")

    except ValueError as error:

        print("Error:", error)


if __name__ == "__main__":
    main()
