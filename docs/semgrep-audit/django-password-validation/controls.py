from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.http import HttpRequest, HttpResponseBadRequest


def update_password(request: HttpRequest):
    user = User(username="sample")
    password = request.POST["password"]  # source: setter
    user.set_password(password)  # finding: setter
    user.save()


def new_account(request: HttpRequest):
    return User.objects.create_user(  # finding: manager
        username="sample", password=request.POST.get("password"),  # source: manager
    )


def empty_password():
    password = ""  # source: empty
    return User.objects.create_user(username="sample", password=password)  # finding: empty


def missing_password(request: HttpRequest):
    password = request.POST.get("password", "")  # finding: default
    return User.objects.create_user(username="sample", password=password)  # source: default


def unusable_password():
    return User.objects.create_user(username="sample", password=None)


def validated(request: HttpRequest):
    password = request.POST["password"]
    try:
        validate_password(password)
    except ValidationError:
        return HttpResponseBadRequest("Password does not meet policy")
    return User.objects.create_user(username="sample", password=password)


def guarded_by_helper(request: HttpRequest):
    check_submission(request)
    user = User(username="sample")
    user.set_password(request.POST["password"])
    user.save()


def incomplete_update(request: HttpRequest):
    user = User(username="sample")
    user.set_password(request.POST["password"])
    user.save(update_fields=["username"])
