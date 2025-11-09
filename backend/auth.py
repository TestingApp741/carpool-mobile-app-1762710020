import logging
from typing import Optional, Dict, Any
from datetime import datetime, timedelta

from backend.database import (
    get_user_by_email,
    create_user,
    update_user_profile,
    get_user_by_id,
    set_user_role,
)
from backend.external_auth_providers import (
    verify_social_token,
    SocialAuthProvider,
)
from backend.session_management import (
    SessionManager,
    TokenValidationError,
    generate_jwt_token,
    decode_jwt_token,
)
from backend.role_management import (
    Role,
    validate_role_selection,
)

logger = logging.getLogger(__name__)


class AuthError(Exception):
    """Base exception for authentication errors."""


class RegistrationError(AuthError):
    pass


class AuthenticationError(AuthError):
    pass


class ProfileUpdateError(AuthError):
    pass


class RoleSelectionError(AuthError):
    pass


class AuthService:
    """
    Service layer encapsulating user registration, authentication (including social login),
    profile management, and role selection.
    """

    _session_manager = SessionManager()  # Singleton session/token manager

    def register(
        self,
        email: str,
        password: str,
        full_name: Optional[str] = None,
        phone_number: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Register a new user with email and password.

        Raises RegistrationError on failure.
        """
        logger.debug("Attempting to register user with email: %s", email)

        if not email or not password:
            logger.warning("Registration failed: Email and password are required")
            raise RegistrationError("Email and password are required")

        existing_user = get_user_by_email(email)
        if existing_user:
            logger.warning("Registration failed: Email %s already registered", email)
            raise RegistrationError("Email already registered")

        try:
            user = create_user(
                email=email,
                password=password,
                full_name=full_name,
                phone_number=phone_number,
                created_at=datetime.utcnow(),
            )
            logger.info("User registered successfully: %s", email)
            return {"user_id": user.id, "email": user.email}
        except Exception as e:
            logger.error("Error during user registration: %s", e, exc_info=True)
            raise RegistrationError("Failed to register user") from e

    def login(
        self,
        email: str,
        password: str,
    ) -> Dict[str, Any]:
        """
        Authenticate user with email and password.

        Returns session token and user info.

        Raises AuthenticationError on failure.
        """
        logger.debug("Login attempt for email: %s", email)

        if not email or not password:
            logger.warning("Login failed: Email and password are required")
            raise AuthenticationError("Email and password are required")

        user = get_user_by_email(email)
        if not user:
            logger.warning("Login failed: User not found for email %s", email)
            raise AuthenticationError("Invalid email or password")

        if not user.verify_password(password):
            logger.warning("Login failed: Incorrect password for email %s", email)
            raise AuthenticationError("Invalid email or password")

        token = generate_jwt_token(user_id=user.id)
        self._session_manager.create_session(user.id, token)

        logger.info("User logged in successfully: %s", email)
        return {"token": token, "user": self._serialize_user(user)}

    def social_login(
        self,
        provider_name: str,
        access_token: str,
    ) -> Dict[str, Any]:
        """
        Authenticate user via social login provider.

        Returns session token and user info.

        Raises AuthenticationError on failure.
        """
        logger.debug("Social login attempt via %s", provider_name)

        try:
            provider = SocialAuthProvider.from_name(provider_name)
        except ValueError:
            logger.warning("Unsupported social login provider: %s", provider_name)
            raise AuthenticationError("Unsupported social login provider")

        try:
            social_user_info = verify_social_token(provider, access_token)
        except Exception as e:
            logger.error("Social token verification failed: %s", e, exc_info=True)
            raise AuthenticationError("Invalid social login token") from e

        email = social_user_info.get("email")
        if not email:
            logger.warning("Social login failed: Email not provided by provider")
            raise AuthenticationError("Email not provided by social login provider")

        user = get_user_by_email(email)
        if not user:
            # Auto-register user from social profile
            try:
                user = create_user(
                    email=email,
                    full_name=social_user_info.get("name"),
                    phone_number=None,
                    created_at=datetime.utcnow(),
                    social_provider=provider_name,
                    social_id=social_user_info.get("id"),
                )
                logger.info("New user created via social login: %s", email)
            except Exception as e:
                logger.error("Failed to create user from social login: %s", e, exc_info=True)
                raise AuthenticationError("Failed to create user from social login") from e

        token = generate_jwt_token(user_id=user.id)
        self._session_manager.create_session(user.id, token)

        logger.info("User logged in via social provider %s: %s", provider_name, email)
        return {"token": token, "user": self._serialize_user(user)}

    def logout(self, token: str) -> None:
        """
        Invalidate the session token to log out the user.

        Raises AuthenticationError if token is invalid.
        """
        logger.debug("Logout attempt with token")

        try:
            payload = decode_jwt_token(token)
            user_id = payload.get("user_id")
            if not user_id:
                logger.warning("Logout failed: Invalid token payload")
                raise AuthenticationError("Invalid token")
        except TokenValidationError as e:
            logger.warning("Logout failed: Token validation error %s", e)
            raise AuthenticationError("Invalid token") from e

        self._session_manager.invalidate_session(user_id, token)
        logger.info("User logged out successfully: user_id=%s", user_id)

    def validate_session(self, token: str) -> Dict[str, Any]:
        """
        Validate session token and return user info.

        Raises AuthenticationError if token is invalid or expired.
        """
        logger.debug("Validating session token")

        try:
            payload = decode_jwt_token(token)
            user_id = payload.get("user_id")
            if not user_id:
                logger.warning("Session validation failed: Invalid token payload")
                raise AuthenticationError("Invalid token")
        except TokenValidationError as e:
            logger.warning("Session validation failed: Token validation error %s", e)
            raise AuthenticationError("Invalid token") from e

        if not self._session_manager.is_session_active(user_id, token):
            logger.warning("Session validation failed: Session inactive or expired")
            raise AuthenticationError("Session expired or invalid")

        user = get_user_by_id(user_id)
        if not user:
            logger.warning("Session validation failed: User not found for user_id %s", user_id)
            raise AuthenticationError("User not found")

        logger.info("Session validated successfully for user_id %s", user_id)
        return self._serialize_user(user)

    def update_profile(
        self,
        user_id: int,
        full_name: Optional[str] = None,
        phone_number: Optional[str] = None,
        additional_fields: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Update user profile information.

        Raises ProfileUpdateError on failure.
        """
        logger.debug("Updating profile for user_id %s", user_id)

        user = get_user_by_id(user_id)
        if not user:
            logger.warning("Profile update failed: User not found %s", user_id)
            raise ProfileUpdateError("User not found")

        update_data = {}
        if full_name is not None:
            update_data["full_name"] = full_name
        if phone_number is not None:
            update_data["phone_number"] = phone_number
        if additional_fields:
            update_data.update(additional_fields)

        if not update_data:
            logger.warning("Profile update failed: No data provided to update")
            raise ProfileUpdateError("No data provided to update")

        try:
            updated_user = update_user_profile(user_id, update_data)
            logger.info("Profile updated successfully for user_id %s", user_id)
            return self._serialize_user(updated_user)
        except Exception as e:
            logger.error("Error updating profile for user_id %s: %s", user_id, e, exc_info=True)
            raise ProfileUpdateError("Failed to update profile") from e

    def select_role(self, user_id: int, role_name: str) -> None:
        """
        Assign a role to the user (e.g., driver or passenger).

        Raises RoleSelectionError on failure.
        """
        logger.debug("Selecting role '%s' for user_id %s", role_name, user_id)

        if not validate_role_selection(role_name):
            logger.warning("Role selection failed: Invalid role '%s'", role_name)
            raise RoleSelectionError(f"Invalid role: {role_name}")

        user = get_user_by_id(user_id)
        if not user:
            logger.warning("Role selection failed: User not found %s", user_id)
            raise RoleSelectionError("User not found")

        try:
            set_user_role(user_id, Role(role_name))
            logger.info("Role '%s' assigned to user_id %s", role_name, user_id)
        except Exception as e:
            logger.error("Error assigning role '%s' to user_id %s: %s", role_name, user_id, e, exc_info=True)
            raise RoleSelectionError("Failed to assign role") from e

    def _serialize_user(self, user: Any) -> Dict[str, Any]:
        """
        Serialize user object to dictionary for API responses.
        """
        return {
            "id": user.id,
            "email": user.email,
            "full_name": getattr(user, "full_name", None),
            "phone_number": getattr(user, "phone_number", None),
            "role": getattr(user, "role", None),
            "created_at": getattr(user, "created_at", None).isoformat() if getattr(user, "created_at", None) else None,
        }