def process_value(value):
    def emit():
        print(value)

    emit()


process_value("ordinary message")
