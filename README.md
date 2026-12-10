# Password Security and User Authentication System

A menu-driven C project for user registration, password-strength checking, login validation, failed-login monitoring, account locking, and login activity reports.

## Preview

When you run `cmain.c`, the program opens this menu:

```text
==============================================
   PASSWORD SECURITY AND AUTHENTICATION SYSTEM
==============================================
1. Register User
2. User Login
3. Display Registered Users
4. Login Activity Report
5. Exit
Enter your choice:
```

### Example registration preview

```text
========== USER REGISTRATION ==========
Enter username: alex
Enter password: Strong@123

Password Strength: STRONG
Enter security question answer: Chennai

Registration successful!
```

### Example login preview

```text
========== USER LOGIN ==========
Enter username: alex
Enter password: Strong@123

Password verified successfully!
Enter security question answer: Chennai

LOGIN SUCCESSFUL! Welcome, alex.
```

### Account protection preview

After 3 failed login attempts, the account is locked:

```text
Incorrect credentials. Failed attempts: 3/3

ACCOUNT LOCKED! Maximum failed attempts reached.
```

## Features

- Register new users and prevent duplicate usernames.
- Evaluate password strength (weak, medium, strong).
- Verify passwords and a security-question answer during login.
- Track unsuccessful login attempts.
- Lock an account after 3 failed attempts.
- Save user records in `users.dat`.
- Append login and registration events to `activity.txt`.
- Display registered users and the activity report.

## C concepts demonstrated

| C concept | Where it is used |
|---|---|
| Arrays | User records and login-attempt records |
| Functions | Registration, login, validation, password strength, account locking |
| Pointers | Passing user records, arrays, and strings to functions |
| Structures | `User`, `LoginAttempt`, and `AccountStatus` |
| Union | Alternative authentication data |
| File pointers | Reading and writing user records and activity logs |
| `static` | Failed-login tracking inside the login validation function |
| `register` | Loop variables |
| `auto` | Temporary validation variables |
| `extern` | Shared maximum failed-attempt configuration |

## Run in Dev-C++

1. Open Dev-C++.
2. Open `cmain.c` from this repository.
3. Select **Execute → Compile & Run**.
4. Register a user, then test login, failed attempts, account locking, and the activity report.

The program creates `users.dat` and `activity.txt` in its working directory when it runs.

## Important security note

This is an educational C project. Its built-in hash function is a simple demonstration and is **not suitable for production password storage**. A real authentication system should use a dedicated password-hashing algorithm such as Argon2id, bcrypt, or scrypt, with appropriate salts and security controls.
