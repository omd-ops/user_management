# users/urls.py
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import RegisterView, AdminCreateView, UserViewSet, EmailOrUsernameTokenObtainPairView
from rest_framework_simplejwt.views import TokenRefreshView
from .views import ChangePasswordView
from .views import UserListView, UserUpdateView,AdminChangeUserPasswordView


router = DefaultRouter()
router.register("users", UserViewSet, basename="user")

urlpatterns = [
    path("register/", RegisterView.as_view(), name="register"),
    path("create-admin/", AdminCreateView.as_view(), name="create-admin"),
    path("token/", EmailOrUsernameTokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    path("", include(router.urls)),
    path('change-password/', ChangePasswordView.as_view(), name='change-password'),
    path('users/', UserListView.as_view(), name='user-list'),
    path('users/<int:pk>/', UserUpdateView.as_view(), name='user-update'),
    path("users/<int:pk>/change-password/", AdminChangeUserPasswordView.as_view(), name="admin-change-user-password"),

]
