# main.py

from auth_system.user_manager import UserManager
from ui import handle_sign_in, handle_sign_up, get_menu_choice

def main():
    """
    Main entry point for the authentication application.
    
    Initializes the UserManager and runs the main application loop,
    orchestrating the user flow by calling functions from the UI module.
    """
    user_manager = UserManager()

    while True:
        choice = get_menu_choice()
        
        if choice == "1":
            handle_sign_up(user_manager)
        elif choice == "2":
            handle_sign_in(user_manager)
        elif choice == "0":
            print("\nGoodbye!")
            break

if __name__ == "__main__":
    main()


