from django.http import HttpRequest
import os
import subprocess


def view(request: HttpRequest):
    os.system(request.POST['command'])
