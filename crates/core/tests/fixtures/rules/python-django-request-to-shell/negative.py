from django.http import HttpRequest
import os
import subprocess


def view(request: HttpRequest):
    subprocess.run(['fixed', request.POST['argument']], shell=False)
    os.system(request.META['SERVER_NAME'])
