"""Bearer authentication for per-sign-in tokens (see models.SignInToken)."""
import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.utils import timezone
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, get_authorization_header

from .models import SignInToken


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def issue(user) -> tuple[str, SignInToken]:
    # Housekeeping: drop this user's expired tokens whenever a new one is issued.
    SignInToken.objects.filter(user=user, expires_at__lt=timezone.now()).delete()
    key = secrets.token_urlsafe(32)
    token = SignInToken.objects.create(user=user, key_hash=hash_key(key),
                                       expires_at=timezone.now() + timedelta(hours=settings.SIGNIN_TOKEN_HOURS))
    return key, token


class SignInTokenAuthentication(BaseAuthentication):
    keyword = b"bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if not parts or parts[0].lower() != self.keyword:
            return None
        if len(parts) != 2:
            raise exceptions.AuthenticationFailed("Invalid bearer header.")
        try:
            key = parts[1].decode()
        except UnicodeError as exc:
            raise exceptions.AuthenticationFailed("Invalid bearer token.") from exc
        token = (SignInToken.objects.select_related("user")
                 .filter(key_hash=hash_key(key), expires_at__gt=timezone.now()).first())
        if token is None or not token.user.is_active:
            raise exceptions.AuthenticationFailed("Your session has expired. Sign in again.")
        request.signin_token = token
        return token.user, token

    def authenticate_header(self, request):
        return "Bearer"
