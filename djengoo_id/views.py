"""
Views pour l'authentification Djengoo dans le client Django
"""

from django.shortcuts import render, redirect, HttpResponse
from django.contrib.auth import login, authenticate
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.conf import settings
import json
import time


@csrf_exempt
def djengoo_login(request):
    """
    Vue de connexion via Djengoo OAuth2 - Retourne JSON pour Flutter
    """
    from django.http import JsonResponse
    
    if request.user.is_authenticated:
        print(f"User already authenticated: {request.user.username}, generating JWT tokens")
        
        # Générer des tokens JWT directement pour l'utilisateur déjà authentifié
        from rest_framework_simplejwt.tokens import RefreshToken
        refresh = RefreshToken.for_user(request.user)
        
        # Retourner JSON pour l'app Flutter
        return JsonResponse({
            'success': True,
            'access': str(refresh.access_token),
            'refresh': str(refresh),
            'user': {
                'id': str(request.user.id),
                'username': request.user.username,
                'email': request.user.email,
                'first_name': getattr(request.user, 'first_name', ''),
                'last_name': getattr(request.user, 'last_name', ''),
            }
        })

    # Nettoyer seulement le code verifier précédent (ne pas flush toute la session)
    request.session.pop('_pkce_code_verifier', None)
    
    # Générer PKCE et construire l'URL directement
    import base64
    import hashlib
    import secrets
    from urllib.parse import urlencode
    code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()
    code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b'=').decode()
    
    # Stocker le code verifier dans le paramètre state (base64 encoded)
    import json
    state_data = {
        'code_verifier': code_verifier,
        'timestamp': str(int(time.time()))
    }
    state = base64.urlsafe_b64encode(json.dumps(state_data).encode()).rstrip(b'=').decode()
    
    print(f"Login - Session key: {request.session.session_key}")
    print(f"Login - Session data: {dict(request.session)}")
    print(f"Login - Code verifier stored in state: {code_verifier[:10]}...")
    print(f"Login - State parameter: {state[:20]}...")
    
    params = {
        'response_type': 'code',
        'client_id': getattr(settings, 'SOCIAL_AUTH_DJENGO_CLIENT_ID', ''),
        'redirect_uri': 'https://maps.djengoo.com/callback',  # Pointe vers le callback Django
        'scope': 'openid profile email',
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
        'state': state  # Stocke le code verifier dans le state
    }

    # Silent login : ajouter prompt=none pour vérifier la session IDP sans UI
    if request.GET.get('silent', '').lower() == 'true':
        params['prompt'] = 'none'
        request.session['_silent_login'] = True
        request.session.save()

    auth_url = 'https://id.djengoo.com/o/authorize/?' + urlencode(params)
    print(f"Login - Generated auth URL: {auth_url}")
    print(f"Login - Full params: {params}")
    
    # Retourner l'URL d'authentification pour que Flutter puisse l'ouvrir
    return JsonResponse({
        'success': True,
        'auth_url': auth_url,
        'state': state,
        'message': 'Open this URL in browser to complete authentication'
    })





@require_http_methods(["POST"])
@csrf_exempt
def token_info(request):
    """
    Endpoint pour vérifier les informations d'un token
    Utile pour les applications SPA/React
    """
    try:
        data = json.loads(request.body)
        access_token = data.get('access_token')
        
        if not access_token:
            return JsonResponse({'error': 'Missing access_token'}, status=400)
        
        # Vérifier le token auprès de l'IDP
        response = requests.get(
            'https://id.djengoo.com/o/userinfo/',
            headers={'Authorization': f'Bearer {access_token}'},
            timeout=10
        )
        
        if response.status_code == 200:
            user_info = response.json()
            return JsonResponse({
                'valid': True,
                'user_info': user_info
            })
        else:
            return JsonResponse({
                'valid': False,
                'error': 'Invalid token'
            }, status=401)
            
    except Exception as e:
        return JsonResponse({
            'valid': False,
            'error': str(e)
        }, status=500)


@login_required
def logout_view(request):
    """
    Vue de déconnexion
    """
    from django.contrib.auth import logout
    logout(request)
    messages.success(request, "Vous avez été déconnecté avec succès.")
    return redirect(settings.LOGIN_URL)


@csrf_exempt
def refresh_token(request):
    """
    Endpoint pour renouveler les tokens JWT
    """
    from django.http import JsonResponse
    from rest_framework_simplejwt.tokens import RefreshToken
    from rest_framework_simplejwt.exceptions import TokenError
    import json
    
    if request.method != 'POST':
        return JsonResponse({'error': 'Method not allowed'}, status=405)
    
    try:
        # Récupérer le refresh token de la requête
        body = json.loads(request.body)
        refresh_token_str = body.get('refresh')
        
        if not refresh_token_str:
            return JsonResponse({'error': 'Refresh token required'}, status=400)
        
        # Valider et renouveler le token
        refresh = RefreshToken(refresh_token_str)
        access = str(refresh.access_token)
        
        return JsonResponse({
            'success': True,
            'access': access,
            'refresh': refresh_token_str  # On peut retourner le même refresh token ou en générer un nouveau
        })
        
    except TokenError as e:
        return JsonResponse({
            'error': 'Invalid refresh token',
            'details': str(e)
        }, status=401)
    except Exception as e:
        return JsonResponse({
            'error': 'Token refresh failed',
            'details': str(e)
        }, status=500)

@csrf_exempt
def callback(request):
    """
    Callback OAuth2 pour Djengoo - retourne des tokens JWT
    """
    from django.conf import settings
    from .backends import DjengooOAuth2
    from rest_framework_simplejwt.tokens import RefreshToken
    from django.http import JsonResponse
    import json
    
    print(f"Callback - Request method: {request.method}")
    print(f"Callback - Headers: {dict(request.headers)}")
    print(f"Callback - GET params: {dict(request.GET)}")
    print(f"Callback - Session key: {request.session.session_key}")
    print(f"Callback - Session data: {dict(request.session)}")
    
    error = request.GET.get("error")
    if error:
        print(f"Callback - OAuth error: {error}")
        # Silent login : si l'IDP retourne login_required, pas de session active
        # On redirige simplement vers la page d'accueil (qui affichera le login normal)
        if error == "login_required" and request.session.get('_silent_login'):
            print("Callback - Silent login failed, redirecting to /")
            request.session.pop('_silent_login', None)
            request.session.pop('_pkce_code_verifier', None)
            request.session.save()
            return redirect('/')

        error_description = request.GET.get("error_description", "")
        print(f"Callback - Error description: {error_description}")
        return JsonResponse({
            'error': error,
            'error_description': error_description
        }, status=400)
    
    code = request.GET.get("code")
    if not code:
        print("Callback - Authorization code missing")
        return JsonResponse({'error': 'Authorization code missing'}, status=400)
    
    print(f"Callback - Received code: {code[:20]}...")
    
    # Récupérer le code verifier depuis le paramètre state
    state = request.GET.get("state")
    code_verifier = None
    
    if state:
        try:
            import base64
            import json
            state_data = json.loads(base64.urlsafe_b64decode(state + '=' * (-len(state) % 4)))
            code_verifier = state_data.get('code_verifier')
            
            # Vérifier que le state n'est pas trop vieux (5 minutes)
            timestamp = int(state_data.get('timestamp', 0))
            if time.time() - timestamp > 300:  # 5 minutes
                print("Callback - State too old")
                return JsonResponse({'error': 'State expired'}, status=400)
                
            print(f"Callback - Retrieved code verifier from state: {code_verifier[:10] if code_verifier else 'None'}...")
        except Exception as e:
            print(f"Callback - Error parsing state: {e}")
    else:
        print("Callback - No state parameter")
    
    if not code_verifier:
        print("Callback - Code verifier missing from state")
        return JsonResponse({'error': 'Code verifier missing from state'}, status=400)
    
    try:
        # Créer une stratégie complète pour le backend
        from social_core.strategy import BaseStrategy
        
        class CompleteDjangoStrategy(BaseStrategy):
            def __init__(self, request):
                self.request = request
                self._pkce_code_verifier = None
            
            def setting(self, name, default=None):
                from django.conf import settings
                return getattr(settings, name, default)
            
            def request_data(self, merge=True):
                if merge:
                    data = {}
                    data.update(self.request.GET.dict())
                    data.update(self.request.POST.dict())
                    return data
                return self.request.GET.dict()
            
            def request_host(self):
                return self.request.get_host()
            
            def redirect(self, url):
                from django.shortcuts import redirect
                return redirect(url)
            
            def session_set(self, name, value):
                self.request.session[name] = value
                self.request.session.modified = True
            
            def session_get(self, name, default=None):
                return self.request.session.get(name, default)
            
            def session_pop(self, name):
                return self.request.session.pop(name, None)
            
            def build_absolute_uri(self, path=None):
                from django.contrib.sites.shortcuts import get_current_site
                from django.conf import settings
                if path is None:
                    path = self.request.get_full_path()
                site = get_current_site(self.request)
                return f"{self.request.scheme}://{site.domain}{path}"
            
            def get_pipeline(self):
                return []
            
            def to_session(self, value, name):
                self.session_set(name, value)
            
            def from_session(self, name):
                return self.session_get(name)
            
            def clean_partial_pipeline(self, name):
                self.session_pop(name)
        
        # Créer une instance du backend avec la stratégie
        strategy = CompleteDjangoStrategy(request)
        backend = DjengooOAuth2(strategy=strategy)
        
        # Stocker le code verifier dans la stratégie pour PKCE
        backend.strategy._pkce_code_verifier = code_verifier
        
        # Utiliser le redirect URI qui correspond à celui utilisé dans login
        redirect_uri = 'https://maps.djengoo.com/callback'
        
        # Échanger le code contre un token via le backend
        token_data = backend.get_access_token(code, redirect_uri=redirect_uri)
        access_token = token_data.get('access_token')
        
        if not access_token:
            return JsonResponse({'error': 'Access token not received'}, status=400)
        
        # Récupérer les données utilisateur via le backend
        user_data = backend.user_data(access_token)
        
        # Utiliser le backend pour créer/mettre à jour l'utilisateur
        user_details = backend.get_user_details(user_data)
        
        # Créer ou récupérer l'utilisateur
        from django.contrib.auth import get_user_model
        User = get_user_model()
        
        user, created = User.objects.get_or_create(
            username=user_details['username'],
            defaults={
                'email': user_details['email'],
                'first_name': user_details['first_name'],
                'last_name': user_details['last_name'],
            }
        )
        
        # Mettre à jour si l'utilisateur existe déjà
        if not created:
            user.email = user_details['email']
            user.first_name = user_details['first_name']
            user.last_name = user_details['last_name']
            user.save()
        
        # Générer des tokens JWT pour cet utilisateur
        refresh = RefreshToken.for_user(user)
        
        # Nettoyer la session
        if '_pkce_code_verifier' in request.session:
            del request.session['_pkce_code_verifier']
        
        # Si la requête vient du frontend React (via fetch), retourner JSON
        if request.headers.get('Accept') == 'application/json' or request.GET.get('format') == 'json':
            return JsonResponse({
                'access': str(refresh.access_token),
                'refresh': str(refresh),
                'user': {
                    'id': str(user.id),
                    'username': user.username,
                    'email': user.email,
                    'first_name': user.first_name,
                    'last_name': user.last_name,
                }
            })
        
        # Retourner une page HTML qui redirige vers l'app Flutter
        from urllib.parse import urlencode, quote
        from django.http import HttpResponse
        
        # Construire les paramètres pour le deep link
        params = {
            'success': 'true',
            'access': str(refresh.access_token),
            'refresh': str(refresh),
            'user_id': str(user.id),
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name or '',
            'last_name': user.last_name or '',
        }
        
        # Deep link vers l'app Flutter
        flutter_deep_link = f"mapsapp://oauth-callback?{urlencode(params)}"
        
        # Page HTML qui redirige vers le deep link
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Redirection vers l'app</title>
            <meta http-equiv="refresh" content="1; url={flutter_deep_link}">
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    height: 100vh;
                    margin: 0;
                    background-color: #f5f5f5;
                }}
                .container {{
                    text-align: center;
                    padding: 40px;
                    background: white;
                    border-radius: 10px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                }}
                .spinner {{
                    border: 4px solid #f3f3f3;
                    border-top: 4px solid #3498db;
                    border-radius: 50%;
                    width: 40px;
                    height: 40px;
                    animation: spin 1s linear infinite;
                    margin: 0 auto 20px;
                }}
                @keyframes spin {{
                    0% {{ transform: rotate(0deg); }}
                    100% {{ transform: rotate(360deg); }}
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="spinner"></div>
                <h2>Redirection vers l'application...</h2>
                <p>Veuillez patienter pendant que nous vous redirigeons vers l'application Maps.</p>
                <p><a href="{flutter_deep_link}">Cliquez ici si la redirection ne fonctionne pas</a></p>
            </div>
            <script>
                // Redirection immédiate via JavaScript
                window.location.href = "{flutter_deep_link}";
            </script>
        </body>
        </html>
        """
        
        return HttpResponse(html_content, content_type='text/html')
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return JsonResponse({
            'error': 'Callback processing failed',
            'details': str(e)
        }, status=500)
