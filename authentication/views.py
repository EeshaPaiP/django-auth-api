import random
from django.contrib.auth.models import User
from django.contrib.auth import authenticate
from django.core.cache import cache

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, permissions
from rest_framework.authtoken.models import Token

# Import the swagger auto_schema helper
from drf_yasg.utils import swagger_auto_schema

from .serializers import RegisterSerializer, VerifyOTPSerializer, LoginSerializer

class RegisterView(APIView):
    permission_classes = [permissions.AllowAny]

    # This explicitly forces Swagger to render the input payload fields
    @swagger_auto_schema(request_body=RegisterSerializer)
    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            otp = f"{random.randint(100000, 999999)}"
            
            cache_payload = {
                "username": serializer.validated_data['username'],
                "password": serializer.validated_data['password'],
                "first_name": serializer.validated_data.get('first_name', ''),
                "last_name": serializer.validated_data.get('last_name', '')
            }
            
            cache.set(f"otp_{email}", otp, timeout=300)
            cache.set(f"user_data_{email}", cache_payload, timeout=300)
            
            print(f"\n[EMAIL SIMULATION] Sent OTP: {otp} to {email}\n")
            return Response({"message": "OTP sent to email successfully."}, status=status.HTTP_200_OK)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class VerifyOTPView(APIView):
    permission_classes = [permissions.AllowAny]

    # Explicitly force schema input parameters mapping
    @swagger_auto_schema(request_body=VerifyOTPSerializer)
    def post(self, request):
        serializer = VerifyOTPSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            user_otp = serializer.validated_data['otp']
            
            cached_otp = cache.get(f"otp_{email}")
            user_data = cache.get(f"user_data_{email}")
            
            if cached_otp and cached_otp == user_otp and user_data:
                User.objects.create_user(
                    username=user_data['username'], 
                    email=email, 
                    password=user_data['password'],
                    first_name=user_data['first_name'],
                    last_name=user_data['last_name']
                )
                cache.delete(f"otp_{email}")
                cache.delete(f"user_data_{email}")
                return Response({"message": "Registration verified successfully!"}, status=status.HTTP_201_CREATED)
            return Response({"error": "Invalid or expired OTP token."}, status=status.HTTP_400_BAD_REQUEST)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class LoginView(APIView):
    permission_classes = [permissions.AllowAny]

    # Explicitly force schema input parameters mapping
    @swagger_auto_schema(request_body=LoginSerializer)
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        if serializer.is_valid():
            email = serializer.validated_data['email']
            password = serializer.validated_data['password']
            
            try:
                user_obj = User.objects.get(email=email)
                username = user_obj.username
            except User.DoesNotExist:
                return Response({"error": "Invalid combination credentials"}, status=status.HTTP_401_UNAUTHORIZED)
            
            user = authenticate(username=username, password=password)
            if user:
                token, _ = Token.objects.get_or_create(user=user)
                response = Response({"message": "Login successful"}, status=status.HTTP_200_OK)
                response.set_cookie(
                    key='auth_token',
                    value=token.key,
                    httponly=True,
                    secure=False,
                    samesite='Lax'
                )
                return response
            return Response({"error": "Invalid combination credentials"}, status=status.HTTP_401_UNAUTHORIZED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class MeView(APIView):
    def get(self, request):
        if not request.user.is_authenticated:
            return Response({"error": "Unauthorized Access"}, status=status.HTTP_401_UNAUTHORIZED)
        return Response({
            "username": request.user.username,
            "email": request.user.email,
            "first_name": request.user.first_name,
            "last_name": request.user.last_name,
            "id": request.user.id
        }, status=status.HTTP_200_OK)


class LogoutView(APIView):
    def post(self, request):
        response = Response({"message": "Logged out successfully"}, status=status.HTTP_200_OK)
        response.delete_cookie('auth_token')
        return response