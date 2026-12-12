from django.contrib.auth.backends import ModelBackend
from django.db.models import Q

from .models import User, EmployeeProfile, VendorProfile


class RoleBasedAuthenticationBackend(ModelBackend):
    """
    Employee login:
        Employee ID or email.

    Admin login:
        Registered email through Employee Login.

    Vendor login:
        Email, vendor code or registered mobile.
    """

    def authenticate(
        self,
        request,
        username=None,
        password=None,
        login_type=None,
        **kwargs
    ):
        if not username or not password or not login_type:
            return None

        identifier = username.strip()

        try:
            if login_type == "EMPLOYEE":
                user = self._authenticate_employee(identifier, password)

            elif login_type == "VENDOR":
                user = self._authenticate_vendor(identifier, password)

            else:
                return None

        except (User.DoesNotExist, User.MultipleObjectsReturned):
            return None

        if user and user.check_password(password):
            if self.user_can_authenticate(user):
                return user

        return None

    def _authenticate_employee(self, identifier, password):
        # Admin signs in through Employee Login using their email.
        privileged_user = User.objects.filter(
            Q(email__iexact=identifier),
            Q(role=User.Roles.ADMIN) | Q(is_superuser=True),
            is_active=True,
        ).first()

        if privileged_user and privileged_user.check_password(password):
            return privileged_user

        # Ordinary IOCL employee: Employee ID or registered email.
        employee_profile = EmployeeProfile.objects.filter(
            Q(employee_id__iexact=identifier)
            | Q(user__email__iexact=identifier),
            is_active=True,
            user__role=User.Roles.EMPLOYEE,
            user__is_active=True,
        ).select_related("user").first()

        if employee_profile and employee_profile.user.check_password(password):
            return employee_profile.user

        return None

    def _authenticate_vendor(self, identifier, password):
        vendor_profile = VendorProfile.objects.filter(
            Q(user__email__iexact=identifier)
            | Q(vendor_code__iexact=identifier)
            | Q(mobile=identifier),
            user__role=User.Roles.VENDOR,
            user__is_active=True,
        ).select_related("user").first()

        return vendor_profile.user if vendor_profile else None