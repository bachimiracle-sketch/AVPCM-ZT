import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FLAG_FILE = os.path.join(BASE_DIR, "software_change.flag")


def set_change_flag():
    with open(FLAG_FILE, "w") as f:
        f.write("changed")


def clear_change_flag():
    if os.path.exists(FLAG_FILE):
        os.remove(FLAG_FILE)


def has_change_flag():
    print("FLAG_FILE_PATH:", FLAG_FILE)
    print("FLAG_EXISTS:", os.path.exists(FLAG_FILE))
    return os.path.exists(FLAG_FILE)