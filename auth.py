
from flask_login import UserMixin
from werkzeug.security import check_password_hash

from database import get_user_by_username, get_user_by_id


class User(UserMixin):

    def __init__(self, user_data):

        self.id = str(user_data["id"])
        self.username = user_data["username"]
        self.role = user_data["role"]
        self.active = bool(user_data["is_active"])

    @property
    def is_active(self):
        return self.active


def authenticate_user(username, password):
    """
    Verify username and password.
    Return User object if authentication succeeds.
    """

    user_data = get_user_by_username(username)

    if not user_data:
        return None

    if not user_data["is_active"]:
        return None

    password_hash = user_data["password_hash"]

    if check_password_hash(password_hash, password):

        return User(user_data)

    return None


def load_user(user_id):
    """
    Load an authenticated user from the database.
    Used by Flask-Login.
    """

    try:
        user_data = get_user_by_id(int(user_id))

        if user_data and user_data["is_active"]:
            return User(user_data)

    except (ValueError, TypeError):
        return None

    return None
