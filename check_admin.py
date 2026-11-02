
from getpass import getpass

from database import get_user_by_username
from auth import authenticate_user


print("\nSECUREWATCH - ADMIN LOGIN DIAGNOSTIC")
print("------------------------------------")

username = input("Enter your admin username: ").strip()
password = getpass("Enter your admin password: ")

# Check whether the user exists
user = get_user_by_username(username)

if not user:

    print("\nERROR: Username not found in database.")

else:

    print("\nUsername found: YES")
    print("Role:", user["role"])
    print("Account active:", bool(user["is_active"]))

    if not user["is_active"]:

        print("ERROR: Administrator account is inactive.")

    else:

        # Test the actual authentication function
        authenticated_user = authenticate_user(
            username,
            password
        )

        if authenticated_user:

            print("\nSUCCESS: Password verification works.")
            print("Administrator authentication is successful.")

        else:

            print("\nERROR: Password verification failed.")
            print("The stored password hash does not match.")
