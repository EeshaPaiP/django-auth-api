from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.authtoken.models import Token

class CookieTokenAuthentication(BaseAuthentication):
    """
    Custom authentication class that reads the DRF Token 
    securely injected inside an HttpOnly cookie named 'auth_token'.
    """
    def authenticate(self, request):
        # Extract the token key directly from the incoming browser cookies
        token_key = request.COOKIES.get('auth_token')
        
        if not token_key:
            return None  # No cookie present, let Django fallback or raise unauthorized if required
        
        try:
            # Query the database for the active token instance
            token = Token.objects.select_related('user').get(key=token_key)
        except Token.DoesNotExist:
            raise AuthenticationFailed("Invalid or expired session token.")
        
        if not token.user.is_active:
            raise AuthenticationFailed("This user account has been deactivated.")
            
        # Return the verified user and the token object to populate request.user
        return (token.user, token)

    def authenticate_header(self, request):
        # Returns instructions to client on failure (triggers custom 401 response structures)
        return 'Cookie realm="api"'