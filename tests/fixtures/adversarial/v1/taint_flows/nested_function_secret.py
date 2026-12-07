def process_key(api_key):
    def emit():
        print(api_key)

    emit()


secret_value = "SyntheticSecretForNested123"
process_key(secret_value)
