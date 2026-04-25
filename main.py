from password_shield.web import create_app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True)
