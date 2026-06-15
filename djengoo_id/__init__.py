"""
Djengoo ID - OAuth2 Provider for Django Applications

Configuration pour utiliser le provider Djengoo avec social-django.
Fournit un backend OAuth2 + PKCE, des vues de login/callback,
et la generation de tokens JWT.
"""

__version__ = "0.1.0"

from .backends import DjengooOAuth2

__all__ = ["DjengooOAuth2", "__version__"]
