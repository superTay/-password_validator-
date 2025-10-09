![Project Banner](python_auth_project_banner.png)
![Build Status](https://img.shields.io/badge/build-passing-brightgreen)
![Python Version](https://img.shields.io/badge/python-3.10-blue)
![License](https://img.shields.io/badge/license-MIT-green)

# Advanced User Authentication System in Python

## Description

This project is a robust, modular, and scalable user registration (sign up) and authentication (sign in) system implemented in Python. It is designed to showcase modern software architecture principles like **low coupling**, **high cohesion**, and **separation of concerns**.

The core logic is encapsulated within a dedicated `auth_system` package, while user interactions are handled by a separate `ui` module. This clean architecture makes `main.py` a lightweight **orchestrator**, resulting in a system that is easy to maintain, scale, and understand.

## Architectural Highlights

- **Modular & Decoupled Architecture**: All core logic is organized into the `auth_system` package. The user interface (`ui.py`) is completely separate from the business logic, demonstrating a clean, professional structure.
- **SOLID Principles in Practice**: The refactoring follows the Single Responsibility Principle, with each module having a distinct job:
  - `user_manager.py`: The "brain" containing all core business logic.
  - `password_validator.py`: Handles password strength validation.
  - `ui.py`: Manages all console input and output.
  - `main.py`: Acts as a simple entry point and orchestrator.
- **Robust Exception Handling**: A custom exception hierarchy inheriting from a base `AuthError` allows for specific and clean error management (`UserAlreadyExistsError`, `AccountLockedError`, etc.).
- **Automated Logging**: A decorator in `utils.py` provides an easy way to log function calls for debugging and monitoring purposes.

## Security & User Experience Features

- **Secure Password Storage**: Passwords are never stored in plain text. They are securely hashed using the industry-standard **`bcrypt`** algorithm.
- **Brute-Force Protection**: To enhance security and improve user experience, login attempts are **limited to three**. After three failed attempts, the user is returned to the main menu.
- **Password Strength Policy**: Enforces strong passwords (minimum length, uppercase, numbers, special characters) via the `password_validator` module.
- **Account Locking Mechanism**: The system includes functionality to temporarily lock accounts, providing another layer of security against unauthorized access.
- **Clear Feedback**: Users receive precise feedback on why an authentication attempt failed through the custom exception system.

## Technologies Used

- Python 3.x
- `bcrypt` for password hashing
- JSON for data persistence

## Project Structure

validador_contraseñas/
├── auth_system/
│ ├── init.py
│ ├── exceptions.py
│ ├── password_validator.py
│ ├── user_manager.py
│ └── user_model.py
├── ui.py
├── main.py
└── users.json

- `main.py`: The main entry point of the application. Orchestrates the program flow.
- `ui.py`: Handles all user-facing interactions, including menus and input/output flows.
- `auth_system/`: The core logic package.
  - `user_manager.py`: The "brain" of the application, managing all user-related business logic.
  - `password_validator.py`: Logic for validating password strength.
  - `exceptions.py`: Custom exception classes for precise error handling.
  - `user_model.py`: Defines the `User` data structure.
  - `utils.py`: Contains utility functions like the logging decorator.
- `users.json`: The file used for storing user data.

## Installation

1.  Clone this repository to your local machine.
2.  Ensure you have Python 3.10 or newer installed.
3.  Install the required dependencies:
    ```
    pip install bcrypt
    ```
4.  Run the application from the root directory:
    ```
    python main.py
    ```

## Usage

Once the script is running, follow the on-screen prompts to:

- **Sign Up**: Create a new user account with a secure password.
- **Sign In**: Log in with your existing credentials.
- **Exit**: Terminate the application.

## Contributing

This project serves as a strong foundation for a real-world application. Contributions, issues, and feature requests are welcome. Please follow standard Git practices by using branches for new features and submitting pull requests.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.

## Contact

Created by superTay. Feel free to connect for collaboration or feedback!
