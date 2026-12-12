
from functools import wraps

from django.contrib import messages
from django.shortcuts import redirect


def role_required(*allowed_roles):
    """
    Restrict access to authenticated users with
    one of the specified roles.

    Superusers are also allowed.
    Supports one or multiple roles.
    """

    def decorator(view_func):

        @wraps(view_func)
        def wrapped(request, *args, **kwargs):

            if not request.user.is_authenticated:
                return redirect('login')

            if (
                request.user.role not in allowed_roles
                and not request.user.is_superuser
            ):
                messages.error(
                    request,
                    'You do not have permission to access that page.'
                )
                return redirect('login')

            return view_func(request, *args, **kwargs)

        return wrapped

    return decorator
