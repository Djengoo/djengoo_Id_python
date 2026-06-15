# Djengoo ID

Django OAuth2 authentication backend for **Djengoo ID Provider**.

This package provides a ready-to-use Django app that enables your Django project to act as an OAuth2 client for the Djengoo identity provider.

## Features

- OAuth2 + PKCE authentication flow (authorization code with S256 challenge)
- JWT token generation via `djangorestframework-simplejwt`
- Custom social-auth backend for seamless integration
- Silent login support (`prompt=none`)
- Token refresh endpoint
- User info endpoint proxy

## Installation

```bash
pip install djengoo_id
```

## Quick Start

1. Add `djengoo` to your `INSTALLED_APPS`:

```python
INSTALLED_APPS = [
    ...
    'djengoo_id',
    'social_django',
    'rest_framework',
    'rest_framework_simplejwt',
]
```

2. Configure Django settings:

```python
# Djengoo OAuth2 settings
SOCIAL_AUTH_DJENGO_CLIENT_ID = 'your-client-id'
SOCIAL_AUTH_DJENGO_CLIENT_SECRET = 'your-client-secret'
SOCIAL_AUTH_DJENGO_SCOPE = ['openid', 'profile', 'email']
REDIRECT_URI = 'https://your-app.com/djengoo/callback'

# Add social-auth backend
AUTHENTICATION_BACKENDS = [
    'djengoo_id.backends.DjengooOAuth2',
    'django.contrib.auth.backends.ModelBackend',
]
```

3. Include URLs:

```python
urlpatterns = [
    path('djengoo/', include('djengoo_id.urls')),
    ...
]
```

## Endpoints

| URL | Method | Description |
|-----|--------|-------------|
| `/djengoo/login/` | POST | Returns JSON with auth URL for Flutter/SPA |
| `/djengoo/callback/` | GET | OAuth2 callback (handles code exchange) |
| `/djengoo/token-info/` | POST | Validate access token against IDP |
| `/djengoo/refresh-token/` | POST | Refresh JWT access token |
| `/djengoo/logout/` | GET | Logout (requires auth) |

## Requirements

- Python >= 3.10
- Django >= 4.2
- social-auth-core >= 4.5
- djangorestframework-simplejwt >= 5.5

## License

MIT
