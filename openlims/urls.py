"""Root URL configuration for OpenLIMS Phase 1."""

from allauth.account.views import LoginView
from allauth.mfa.base.views import IndexView as MFAIndexView
from django.urls import include, path

from apps.core import views as core_views

urlpatterns = [
    path("healthz", core_views.healthz, name="healthz"),
    path("readyz", core_views.readyz, name="readyz"),
    # Wire manifest template paths while delegating auth/MFA logic to django-allauth>=65.
    path(
        "accounts/login/",
        LoginView.as_view(template_name="accounts/login.html"),
        name="account_login",
    ),
    path(
        "accounts/2fa/",
        MFAIndexView.as_view(template_name="accounts/mfa_index.html"),
        name="mfa_index",
    ),
    path("accounts/", include("allauth.urls")),
    path("", include("apps.ui.urls")),
]
