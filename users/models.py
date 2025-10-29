from django.contrib.auth.models import AbstractUser
from django.db import models
from django.core.exceptions import ValidationError


class CustomUser(AbstractUser):
    ROLE_CHOICES = (
        ('admin', 'Admin'),
        ('user', 'User'),
    )

    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='user')
    phone = models.CharField(max_length=15, blank=True, null=True)
    email = models.EmailField(unique=True)

    def clean(self):
        # Validation only for admin emails
        if self.role == 'admin' and self.email and not self.email.lower().endswith('@ht.com'):
            raise ValidationError({"email": "Admin email must end with '@ht.com'"})

    def save(self, *args, **kwargs):
        # Auto-set is_staff based on role
        # Only 'admin' role is considered staff; Django superusers already have
        # appropriate flags (is_superuser/is_staff) when created via createsuperuser.
        self.is_staff = self.role == 'admin'
        super().save(*args, **kwargs)

    def __str__(self):
        return self.username
