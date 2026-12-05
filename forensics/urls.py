from django.urls import include, path
from rest_framework.authtoken.views import obtain_auth_token
from rest_framework.routers import DefaultRouter

from . import auth_views, intel_views
from .views import EmailSampleViewSet, YaraRulesViewSet

router = DefaultRouter()
router.register("emails", EmailSampleViewSet, basename="email")
router.register("yara", YaraRulesViewSet, basename="yara")

urlpatterns = [
    path("auth/token/", obtain_auth_token, name="api-token"),
    path("auth/login/", auth_views.login, name="auth-login"),
    path("auth/logout/", auth_views.logout, name="auth-logout"),
    path("auth/me/", auth_views.me, name="auth-me"),
    path("health/", auth_views.health, name="health"),
    path("cases/", intel_views.cases, name="cases"),
    path("indicators/", intel_views.indicators, name="indicators"),
    path("attachments/", intel_views.AttachmentList.as_view(), name="attachments"),
    path("", include(router.urls)),
]
