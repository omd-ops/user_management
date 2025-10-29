from rest_framework import permissions
from django.contrib.auth import get_user_model
User = get_user_model()
class IsAdminOrSelf(permissions.BasePermission):
    """
    Custom permission:
    - Admins can view, update, or delete any user.
    - Normal users can only view/update their own record.
    """

    def has_permission(self, request, view):
        # Require authentication for any user-related actions
        # Detailed object-level access is enforced in has_object_permission or in views
        return request.user.is_authenticated

    def has_object_permission(self, request, view, obj):
        # Django superusers (is_superuser) can access everything
        if getattr(request.user, 'is_superuser', False):
            return True

        # Admins can access users (role == 'user') and their own record,
        # but cannot access other admins/superadmins
        if getattr(request.user, 'role', None) == 'admin':
            if obj == request.user:
                return True
            return getattr(obj, 'role', None) == 'user'

        # Normal users can only access their own data
        return obj == request.user
