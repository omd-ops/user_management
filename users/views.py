from rest_framework import viewsets, status, generics, permissions
from rest_framework.response import Response
from django.contrib.auth import get_user_model
from django.shortcuts import get_object_or_404
from rest_framework.exceptions import PermissionDenied
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import (
    UserSerializer,
    UserUpdateSerializer,
    RegisterSerializer,
    AdminCreateSerializer,
    EmailOrUsernameTokenObtainPairSerializer,
    ChangePasswordSerializer,
)
from .permissions import IsAdminOrSelf

User = get_user_model()


# -------------------- Registration --------------------
class RegisterView(generics.CreateAPIView):
    """
    Register a new user or admin.
    - Normal user can self-register (no token required).
    - Admin creation requires an authenticated admin.
    """
    queryset = User.objects.all()
    serializer_class = RegisterSerializer

    def create(self, request, *args, **kwargs):
        # Ensure default role is 'user' for self-registration when not provided
        data = request.data.copy()
        role = data.get("role", "user")

        # Only admin (or staff) can create another admin
        if role == "admin":
            if not request.user.is_authenticated:
                return Response(
                    {"error": "Authentication required to create an admin."},
                    status=status.HTTP_401_UNAUTHORIZED
                )
            if not request.user.is_staff:
                return Response(
                    {"error": "Only admin users can create another admin."},
                    status=status.HTTP_403_FORBIDDEN
                )
        serializer = self.get_serializer(data=data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        # Generate JWT tokens only for normal users
        tokens = None
        if role == "user":
            refresh = RefreshToken.for_user(user)
            tokens = {"refresh": str(refresh), "access": str(refresh.access_token)}

        data = {
            "message": "User registered successfully",
            "user": UserSerializer(user).data,
        }

        if tokens:
            data["tokens"] = tokens

        return Response(data, status=status.HTTP_201_CREATED)


# -------------------- Admin-Only Create --------------------
class AdminCreateView(generics.CreateAPIView):
    """
    Admin-only endpoint for creating other admins.
    """
    permission_classes = [permissions.IsAuthenticated]
    serializer_class = AdminCreateSerializer

    def create(self, request, *args, **kwargs):
        # Only admin users can access this endpoint
        if request.user.role != "admin":
            return Response({"detail": "Only admins can create other admins."}, status=403)

        # Force role to always be 'admin'
        data = request.data.copy()
        data["role"] = "admin"

        serializer = self.get_serializer(data=data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        admin_user = serializer.save()

        # Properly serialize the created admin user
        response_data = UserSerializer(admin_user).data

        return Response(
            {"message": "Admin created successfully.", "admin": response_data},
            status=status.HTTP_201_CREATED
        )



# -------------------- Login (email or username) --------------------
class EmailOrUsernameTokenObtainPairView(APIView):
    """
    Login with either email or username and get JWT tokens.
    """
    permission_classes = [permissions.AllowAny]

    def post(self, request, *args, **kwargs):
        serializer = EmailOrUsernameTokenObtainPairSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        return Response(serializer.validated_data, status=status.HTTP_200_OK)


# -------------------- Change Password --------------------
class ChangePasswordView(generics.UpdateAPIView):
    """
    Allow authenticated users to change their password.
    """
    serializer_class = ChangePasswordSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return self.request.user

    def update(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data, context={'request': request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"detail": "Password updated successfully."}, status=status.HTTP_200_OK)


# -------------------- User Management (Admin / Self) --------------------
class UserViewSet(viewsets.ModelViewSet):
    """
    Admins: list/retrieve/update/delete any user.
    Users: view/update only their own profile.
    """
    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [IsAdminOrSelf]

    def list(self, request, *args, **kwargs):
        # Django superusers can list all users
        if getattr(request.user, 'is_superuser', False):
            return super().list(request, *args, **kwargs)

        # Admin can list only users with role 'user'
        if getattr(request.user, 'role', None) == 'admin':
            queryset = self.filter_queryset(self.get_queryset().filter(role='user'))
            page = self.paginate_queryset(queryset)
            if page is not None:
                serializer = self.get_serializer(page, many=True)
                return self.get_paginated_response(serializer.data)
            serializer = self.get_serializer(queryset, many=True)
            return Response(serializer.data)

        # Other users cannot list
        return Response({"detail": "You do not have permission to view all users."}, status=403)

    def destroy(self, request, *args, **kwargs):
        # Django superusers can delete anyone
        if getattr(request.user, 'is_superuser', False):
            return super().destroy(request, *args, **kwargs)

        # Admin can delete only users with role 'user'
        if getattr(request.user, 'role', None) == 'admin':
            obj = self.get_object()
            if getattr(obj, 'role', None) != 'user':
                return Response({"detail": "You do not have permission to delete this user."}, status=403)
            return super().destroy(request, *args, **kwargs)

        return Response({"detail": "You do not have permission to delete users."}, status=403)


# -------------------- User Listing (Admin or Self) --------------------
class UserListView(generics.ListAPIView):
    """
    Admin can see all users.
    User sees only their own info.
    """
    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        if self.request.user.is_staff:
            return User.objects.all()
        return User.objects.filter(id=self.request.user.id)


# -------------------- User Update --------------------
class UserUpdateView(generics.RetrieveUpdateAPIView):
    """
    Admin can update any user.
    User can update only their own info.
    """
    queryset = User.objects.all()
    serializer_class = UserUpdateSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        user = self.request.user
        pk = self.kwargs.get('pk')

        # Django superusers can access any user
        if getattr(user, 'is_superuser', False):
            return User.objects.get(pk=pk)

        # Admin can access users (role == 'user') and their own account
        if getattr(user, 'role', None) == 'admin':
            if int(pk) == user.id:
                return user
            target = User.objects.get(pk=pk)
            if getattr(target, 'role', None) == 'user':
                return target
            raise permissions.PermissionDenied("You can only update user accounts, not other admins.")

        # Normal user can only access their own account
        if int(pk) != user.id:
            raise permissions.PermissionDenied("You can only update your own account.")
        return user

    def update(self, request, *args, **kwargs):
        instance = self.get_object()
        serializer = self.get_serializer(instance, data=request.data, partial=True, context={'request': request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"message": "User updated successfully", "user": serializer.data})

class AdminChangeUserPasswordView(generics.UpdateAPIView):
    serializer_class = ChangePasswordSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        user_id = self.kwargs.get('pk')
        if self.request.user.role != 'admin':
            raise PermissionDenied("Only admin can change another user's password.")
        return get_object_or_404(User, pk=user_id)
