from rest_framework import serializers
from django.contrib.auth import get_user_model, authenticate
from rest_framework_simplejwt.tokens import RefreshToken
from django.core.validators import validate_email
import re

User = get_user_model()


# Password Strength Validator
def validate_strong_password(password):
    if len(password) < 8:
        raise serializers.ValidationError("Password must be at least 8 characters long.")
    if not re.search(r"[A-Z]", password):
        raise serializers.ValidationError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise serializers.ValidationError("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise serializers.ValidationError("Password must contain at least one digit.")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        raise serializers.ValidationError("Password must contain at least one special character.")
    return password


# Base User Serializer
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'username', 'email', 'first_name', 'last_name', 'role', 'phone']


# Register Serializer (User or Admin)
class RegisterSerializer(serializers.ModelSerializer):
    confirm_password = serializers.CharField(write_only=True)
    tokens = serializers.SerializerMethodField(read_only=True)

    class Meta:
        model = User
        fields = [
            'username', 'email', 'first_name', 'last_name', 'phone',
            'password', 'confirm_password', 'role', 'tokens'
        ]
        extra_kwargs = {'password': {'write_only': True}}

    def get_tokens(self, obj):
        refresh = RefreshToken.for_user(obj)
        return {'refresh': str(refresh), 'access': str(refresh.access_token)}

    def validate_email(self, value):
        validate_email(value)
        return value.lower()

    def validate(self, data):
        password = data.get("password")
        confirm_password = data.get("confirm_password")
        role = data.get("role", "user")
        email = data.get("email", "")

        if password != confirm_password:
            raise serializers.ValidationError({"password": "Passwords do not match."})

        validate_strong_password(password)

        # Admin email restriction
        if role == "admin" and not email.endswith("@ht.com"):
            raise serializers.ValidationError({"email": "Admin email must end with '@ht.com'."})

        return data

    def create(self, validated_data):
        validated_data.pop('confirm_password', None)
        password = validated_data.pop('password')
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user


# Change Password Serializer
class ChangePasswordSerializer(serializers.Serializer):
    old_password = serializers.CharField(write_only=True, required=True)
    new_password = serializers.CharField(write_only=True, required=True)
    confirm_password = serializers.CharField(write_only=True, required=True)

    def validate(self, data):
        user = self.context['request'].user
        old_password = data.get('old_password')
        new_password = data.get('new_password')
        confirm_password = data.get('confirm_password')

        if not user.check_password(old_password):
            raise serializers.ValidationError({"old_password": "Old password is incorrect."})

        if new_password != confirm_password:
            raise serializers.ValidationError({"new_password": "New passwords do not match."})

        validate_strong_password(new_password)
        return data

    def save(self, **kwargs):
        user = self.context['request'].user
        user.set_password(self.validated_data['new_password'])
        user.save()
        return user


# Admin Create Serializer
class AdminCreateSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=8)
    confirm_password = serializers.CharField(write_only=True, min_length=8)
    tokens = serializers.SerializerMethodField(read_only=True)

    class Meta:
        model = User
        fields = [
            "username",
            "email",
            "first_name",
            "last_name",
            "phone",
            "password",
            "confirm_password",
            "tokens",
        ]

    def get_tokens(self, obj):
        refresh = RefreshToken.for_user(obj)
        return {"refresh": str(refresh), "access": str(refresh.access_token)}

    def validate_email(self, value):
        email = value.lower()
        if not email.endswith("@ht.com"):
            raise serializers.ValidationError("Admin email must end with '@ht.com'.")
        if User.objects.filter(email=email).exists():
            raise serializers.ValidationError("This email is already registered.")
        return email

    def validate(self, attrs):
        if attrs.get("password") != attrs.get("confirm_password"):
            raise serializers.ValidationError({"password": "Passwords do not match."})
        validate_strong_password(attrs.get("password"))
        return attrs

    def create(self, validated_data):
        validated_data.pop("confirm_password", None)
        password = validated_data.pop("password")

        email = validated_data["email"].lower()
        validated_data["email"] = email

        # Generate default username from email
        base_username = email.split("@")[0]
        username = validated_data.get("username") or base_username

        # Ensure username is unique
        counter = 1
        new_username = username
        while User.objects.filter(username=new_username).exists():
            new_username = f"{username}{counter}"
            counter += 1
        validated_data["username"] = new_username

        # Enforce admin-only creation
        validated_data["role"] = "admin"
        validated_data["is_staff"] = True

        # Create user
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user



# Login Serializer (email or username)
class EmailOrUsernameTokenObtainPairSerializer(serializers.Serializer):
    email = serializers.EmailField(required=False)
    username = serializers.CharField(required=False)
    password = serializers.CharField(write_only=True, required=True)

    def validate(self, attrs):
        email = attrs.get("email")
        username = attrs.get("username")
        password = attrs.get("password")

        if not email and not username:
            raise serializers.ValidationError("Provide either email or username and password.")

        user = None
        if email:
            try:
                user_obj = User.objects.get(email=email.lower())
                user = authenticate(username=user_obj.username, password=password)
            except User.DoesNotExist:
                raise serializers.ValidationError("Invalid credentials.")
        else:
            user = authenticate(username=username, password=password)

        if not user:
            raise serializers.ValidationError("Invalid credentials.")
        if not user.is_active:
            raise serializers.ValidationError("User account is disabled.")

        refresh = RefreshToken.for_user(user)
        return {
            "refresh": str(refresh),
            "access": str(refresh.access_token),
            "user": UserSerializer(user, context=self.context).data,
        }


# User Update Serializer

class UserUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['username', 'email', 'first_name', 'last_name', 'phone', 'role']
        extra_kwargs = {'role': {'required': False}}

    def update(self, instance, validated_data):
        request = self.context.get('request')

        # Only admin can change role, and not their own
        if 'role' in validated_data:
            if not request.user.is_staff:
                validated_data.pop('role')
            elif request.user.is_staff and instance == request.user:
                validated_data.pop('role', None)

        return super().update(instance, validated_data)
