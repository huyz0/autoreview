from django.http import HttpRequest


def view(request: HttpRequest):
    with open('fixed.txt', 'w') as output:
        output.write(request.POST['body'])
