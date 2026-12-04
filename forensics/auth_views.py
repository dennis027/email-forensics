"""Sign-in endpoints for the web frontend."""
from django.contrib.auth import authenticate
from drf_spectacular.utils import extend_schema, inline_serializer
from rest_framework import serializers, status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle

from .authentication import issue
from .models import SignInToken


def user_payload(user):
    return {"username": user.username, "display_name": user.get_full_name() or user.username,
            "is_staff": user.is_staff}


class LoginThrottle(SimpleRateThrottle):
    """Per client address, whatever the outcome (DEFAULT_THROTTLE_RATES["login"])."""

    scope = "login"

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


@extend_schema(request=inline_serializer("Login", {"username": serializers.CharField(),
                                                   "password": serializers.CharField()}),
               responses={200: dict})
@api_view(["POST"])
@permission_classes([AllowAny])
@throttle_classes([LoginThrottle])
def login(request):
    username = str(request.data.get("username", ""))[:150]
    password = str(request.data.get("password", ""))[:256]
    user = authenticate(request, username=username, password=password)
    if user is None or not user.is_active:
        return Response({"detail": "Wrong username or password."}, status=status.HTTP_400_BAD_REQUEST)
    key, token = issue(user)
    return Response({"token": key, "expires_at": token.expires_at, "user": user_payload(user)})


@extend_schema(request=None, responses={204: None})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def logout(request):
    token = getattr(request, "signin_token", None)
    if isinstance(token, SignInToken):
        token.delete()
    return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema(responses={200: dict})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def me(request):
    return Response(user_payload(request.user))


@extend_schema(responses={200: dict})
@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    from django.db import connection

    with connection.cursor() as cur:
        cur.execute("SELECT 1")
    return Response({"status": "ok"})
