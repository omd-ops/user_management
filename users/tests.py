from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase, APIClient
from django.contrib.auth import get_user_model

User = get_user_model()


class UserManagementTests(APITestCase):
    """
    Test suite for registration, login, and permission flows
    """

    def setUp(self):
        # Create an admin user manually
        self.admin = User.objects.create_user(
            username="adminuser",
            email="admin@ht.com",
            password="Admin@123",
            role="admin"
        )
        # Create a normal user
        self.user = User.objects.create_user(
            username="normaluser",
            email="user@ht.com",
            password="User@123",
            role="user"
        )

        self.admin_client = APIClient()
        self.user_client = APIClient()

        # Get admin token
        token_url = reverse("token_obtain_pair")
        res = self.client.post(token_url, {"email": "admin@ht.com", "password": "Admin@123"}, format="json")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.admin_access = res.data["access"]
        self.admin_client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_access}")

        # Get user token
        res2 = self.client.post(token_url, {"username": "normaluser", "password": "User@123"}, format="json")
        self.assertEqual(res2.status_code, status.HTTP_200_OK)
        self.user_access = res2.data["access"]
        self.user_client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.user_access}")

        self.register_url = reverse("register")
        self.create_admin_url = reverse("create-admin")
        self.token_url = reverse("token_obtain_pair")
        self.users_url = reverse("user-list")

    def test_register_user_success(self):
        """✅ Register a valid user"""
        payload = {
            "email": "newuser@ht.com",
            "username": "newuser",
            "first_name": "New",
            "last_name": "User",
            "password": "NewUser@123",
            "password2": "NewUser@123",
        }
        res = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(res.status_code, status.HTTP_201_CREATED)
        self.assertIn("tokens", res.data)
        self.assertEqual(res.data["user"]["email"], "newuser@ht.com")
        self.assertEqual(res.data["user"]["role"], "user")

    def test_register_user_invalid_email(self):
        """❌ Email not ending with @ht.com should fail"""
        payload = {
            "email": "invalid@gmail.com",
            "username": "baduser",
            "password": "Pass@123",
            "password2": "Pass@123",
        }
        res = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("Email must end with '@ht.com'", str(res.data))

    def test_register_user_weak_password(self):
        """❌ Weak password should fail validation"""
        payload = {
            "email": "weakpass@ht.com",
            "username": "weak",
            "password": "12345",
            "password2": "12345",
        }
        res = self.client.post(self.register_url, payload, format="json")
        self.assertEqual(res.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertIn("Password must be at least 8 characters", str(res.data) or "must contain", str(res.data))

    def test_login_with_email(self):
        """✅ Login with email should succeed"""
        res = self.client.post(self.token_url, {"email": "user@ht.com", "password": "User@123"}, format="json")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn("access", res.data)
        self.assertEqual(res.data["user"]["email"], "user@ht.com")

    def test_login_with_username(self):
        """✅ Login with username should succeed"""
        res = self.client.post(self.token_url, {"username": "normaluser", "password": "User@123"}, format="json")
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertIn("access", res.data)
        self.assertEqual(res.data["user"]["username"], "normaluser")

    def test_admin_can_list_users(self):
        """✅ Admin should be able to list all users"""
        res = self.admin_client.get(self.users_url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(res.data), 2)

    def test_user_cannot_list_all_users(self):
        """❌ Normal user should NOT be able to list all users"""
        res = self.user_client.get(self.users_url)
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_user_can_view_self(self):
        """✅ Normal user can view own profile"""
        url = reverse("user-detail", kwargs={"pk": self.user.id})
        res = self.user_client.get(url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        self.assertEqual(res.data["email"], "user@ht.com")

    def test_user_cannot_delete_other_user(self):
        """❌ Normal user cannot delete another user"""
        url = reverse("user-detail", kwargs={"pk": self.admin.id})
        res = self.user_client.delete(url)
        self.assertEqual(res.status_code, status.HTTP_403_FORBIDDEN)

    def test_admin_can_delete_user(self):
        """✅ Admin can delete a user"""
        url = reverse("user-detail", kwargs={"pk": self.user.id})
        res = self.admin_client.delete(url)
        self.assertEqual(res.status_code, status.HTTP_204_NO_CONTENT)
        self.assertFalse(User.objects.filter(id=self.user.id).exists())
