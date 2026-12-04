import tempfile


def predictable():
    # audit: native python-predictable-shared-temp-file
    return open("/tmp/review-python-fixed", "w")


def separates_name_from_open():
    # audit: native python-tempfile-mktemp
    return tempfile.mktemp()


def allocated_owned():
    return tempfile.NamedTemporaryFile()
