#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#define MAX_USERS 50
#define MAX_LOG_RECORDS 100
#define USER_FILE "users.dat"
#define LOG_FILE "login_log.txt"

// STORAGE CLASS: extern (shared security configuration)
extern const int MAX_ATTEMPTS;
extern const int MIN_PASSWORD_LENGTH;

// UNION: holds either OTP data or security-question answer hash
union AuthData {
    char otp[7];
    char answerHash[40];
};

// STRUCTURE: AccountStatus tracks failed attempts and lock state
struct AccountStatus {
    int failedCount;
    int isLocked;
    time_t lockedAt;
};

// STRUCTURE: User stores credentials, alt auth, and account status
struct User {
    char username[30];          // ARRAY: stores username
    char passHash[65];          // ARRAY: stores hashed password (no plain text)
    union AuthData alt;         // UNION: alternative auth data
    int authType;               // 1 = OTP, 2 = Security Question
    struct AccountStatus status;
};

// STRUCTURE: LoginAttempt stores a single login event
struct LoginAttempt {
    char username[30];          // ARRAY: username for this attempt
    char timestamp[25];         // ARRAY: formatted date/time
    char result[10];            // ARRAY: SUCCESS, FAILED, or LOCKED
};

// ARRAY: in-memory tables for users and login attempt records
struct User users[MAX_USERS];
int userCount = 0;

struct LoginAttempt attempts[MAX_LOG_RECORDS];
int attemptCount = 0;

// Helper: remove trailing newline from fgets input
void trimNewline(char *str) { // POINTER: string passed by address
    size_t len = strlen(str);
    if (len > 0 && str[len - 1] == '\n') {
        str[len - 1] = '\0';
    }
}

// Helper: djb2 hash function (converts plain text into hash string)
void hashString(const char *input, char *output) { // POINTERS: input and output strings
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*input++) != 0) {
        hash = ((hash << 5) + hash) + (unsigned long)c;
    }
    sprintf(output, "%lu", hash);
}

// Helper: get current timestamp string
void getTimestamp(char *buffer, size_t size) { // POINTER: buffer
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    if (t != NULL) {
        strftime(buffer, size, "%Y-%m-%d %H:%M:%S", t);
    } else {
        snprintf(buffer, size, "unknown-time");
    }
}

// FILE POINTER: load existing users from users.dat
void loadUsers(void) {
    FILE *fp = fopen(USER_FILE, "rb"); // FILE POINTER
    if (fp == NULL) {
        return; // File does not exist yet on first run
    }
    userCount = 0;
    while (userCount < MAX_USERS && fread(&users[userCount], sizeof(struct User), 1, fp) == 1) {
        userCount++;
    }
    fclose(fp);
}

// FILE POINTER: save all users to users.dat
void saveUsers(void) {
    FILE *fp = fopen(USER_FILE, "wb"); // FILE POINTER
    if (fp == NULL) {
        printf("Error: Could not open %s for writing.\n", USER_FILE);
        return;
    }
    fwrite(users, sizeof(struct User), (size_t)userCount, fp);
    fclose(fp);
}

// FILE POINTER: append a login attempt to login_log.txt
void logAttempt(struct LoginAttempt *a) { // POINTER: LoginAttempt struct
    FILE *fp = fopen(LOG_FILE, "a"); // FILE POINTER
    if (fp != NULL) {
        fprintf(fp, "[%s] User: %-15s | Status: %s\n", a->timestamp, a->username, a->result);
        fclose(fp);
    }
    if (attemptCount < MAX_LOG_RECORDS) {
        attempts[attemptCount++] = *a;
    }
}

// FUNCTION: evaluate password strength (returns 1 = Weak, 2 = Medium, 3 = Strong)
int checkPasswordStrength(const char *pwd) { // POINTER: password string
    // STORAGE CLASS: auto for temporary validation variables
    auto int hasUpper = 0;
    auto int hasLower = 0;
    auto int hasDigit = 0;
    auto int hasSpecial = 0;
    auto int score = 0;
    int len = (int)strlen(pwd);

    for (int i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)pwd[i];
        if (isupper(ch)) hasUpper = 1;
        else if (islower(ch)) hasLower = 1;
        else if (isdigit(ch)) hasDigit = 1;
        else hasSpecial = 1;
    }

    if (len >= MIN_PASSWORD_LENGTH) score++;
    score += hasUpper + hasLower + hasDigit + hasSpecial;

    if (len < MIN_PASSWORD_LENGTH || score <= 2) {
        printf("Password Strength: Weak (need >= %d chars, upper, lower, digit, symbol)\n",
               MIN_PASSWORD_LENGTH);
        return 1;
    } else if (score <= 4) {
        printf("Password Strength: Medium\n");
        return 2;
    } else {
        printf("Password Strength: Strong\n");
        return 3;
    }
}

// FUNCTION: lock an account after repeated failures
void lockAccount(struct AccountStatus *st, const char *username) { // POINTERS: status & username
    st->isLocked = 1;
    st->lockedAt = time(NULL);
    printf("ACCOUNT LOCKED: '%s' exceeded %d failed login attempts.\n", username, MAX_ATTEMPTS);
}

// FUNCTION: register a new user
void registerUser(struct User *u, const char *pwd) { // POINTERS: User record and password
    char otpBuf[20];
    char ansBuffer[50];
    char choiceBuf[10];

    hashString(pwd, u->passHash);
    u->status.failedCount = 0;
    u->status.isLocked = 0;
    u->status.lockedAt = 0;

    printf("Choose backup auth method (1 = OTP, 2 = Security Question): ");
    fgets(choiceBuf, sizeof(choiceBuf), stdin);
    u->authType = (choiceBuf[0] == '2') ? 2 : 1;

    if (u->authType == 1) {
        printf("Enter 6-digit backup OTP: ");
        fgets(otpBuf, sizeof(otpBuf), stdin);
        trimNewline(otpBuf);
        snprintf(u->alt.otp, sizeof(u->alt.otp), "%s", otpBuf);
    } else {
        printf("Security Question - What is your favorite city? ");
        fgets(ansBuffer, sizeof(ansBuffer), stdin);
        trimNewline(ansBuffer);
        hashString(ansBuffer, u->alt.answerHash);
    }

    users[userCount++] = *u;
    saveUsers();
    printf("User '%s' registered successfully!\n", u->username);
}

// FUNCTION: validate login credentials and track failed attempts
void validateLogin(const char *name, const char *pwd) { // POINTERS: username and password
    // STORAGE CLASS: static tracks total failed attempts across function calls
    static int sessionFailedLogins = 0;

    // STORAGE CLASS: register for fast loop iteration
    register int i;
    int foundIdx = -1;

    for (i = 0; i < userCount; i++) {
        if (strcmp(users[i].username, name) == 0) {
            foundIdx = i;
            break;
        }
    }

    struct LoginAttempt attempt;
    snprintf(attempt.username, sizeof(attempt.username), "%s", name);
    getTimestamp(attempt.timestamp, sizeof(attempt.timestamp));

    if (foundIdx == -1) {
        sessionFailedLogins++;
        strcpy(attempt.result, "FAILED");
        logAttempt(&attempt);
        printf("Login failed: User not found. (Session failed attempts: %d)\n", sessionFailedLogins);
        return;
    }

    struct User *u = &users[foundIdx]; // POINTER: points to matched user record

    if (u->status.isLocked) {
        strcpy(attempt.result, "LOCKED");
        logAttempt(&attempt);
        printf("Access denied: Account '%s' is LOCKED.\n", u->username);
        return;
    }

    // STORAGE CLASS: auto for temporary hash comparison
    auto char inputHash[65];
    hashString(pwd, inputHash);

    if (strcmp(u->passHash, inputHash) == 0) {
        u->status.failedCount = 0;
        saveUsers();
        strcpy(attempt.result, "SUCCESS");
        logAttempt(&attempt);
        printf("Login successful! Welcome, %s.\n", u->username);
    } else {
        u->status.failedCount++;
        sessionFailedLogins++;
        if (u->status.failedCount >= MAX_ATTEMPTS) {
            lockAccount(&u->status, u->username);
            strcpy(attempt.result, "LOCKED");
        } else {
            strcpy(attempt.result, "FAILED");
            printf("Invalid password. Attempts remaining: %d (Session failures: %d)\n",
                   MAX_ATTEMPTS - u->status.failedCount, sessionFailedLogins);
        }
        saveUsers();
        logAttempt(&attempt);
    }
}

// FILE POINTER: display login activity report from login_log.txt
void viewLoginReport(void) {
    FILE *fp = fopen(LOG_FILE, "r"); // FILE POINTER
    char line[128];

    printf("\n--- Login Activity Report ---\n");
    if (fp == NULL) {
        printf("No login attempts recorded yet.\n");
        return;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        printf("%s", line);
    }
    fclose(fp);
}

int main(void) {
    char choiceBuf[10];
    int choice = 0;

    loadUsers();

    while (1) {
        printf("\n=== Password Security & User Authentication ===\n");
        printf("1. Register\n");
        printf("2. Login\n");
        printf("3. View login report\n");
        printf("4. Exit\n");
        printf("Enter choice: ");

        if (fgets(choiceBuf, sizeof(choiceBuf), stdin) == NULL) {
            break;
        }
        if (sscanf(choiceBuf, "%d", &choice) != 1) {
            printf("Invalid input. Enter 1-4.\n");
            continue;
        }

        if (choice == 1) {
            if (userCount >= MAX_USERS) {
                printf("User limit reached.\n");
                continue;
            }
            struct User newUser;
            char pwd[50];
            memset(&newUser, 0, sizeof(newUser));

            printf("Enter username: ");
            fgets(newUser.username, sizeof(newUser.username), stdin);
            trimNewline(newUser.username);

            if (newUser.username[0] == '\0') {
                printf("Username cannot be empty.\n");
                continue;
            }

            // STORAGE CLASS: register for duplicate check loop
            register int i;
            int exists = 0;
            for (i = 0; i < userCount; i++) {
                if (strcmp(users[i].username, newUser.username) == 0) {
                    exists = 1;
                    break;
                }
            }
            if (exists) {
                printf("Username already exists!\n");
                continue;
            }

            printf("Enter password: ");
            fgets(pwd, sizeof(pwd), stdin);
            trimNewline(pwd);

            if (checkPasswordStrength(pwd) == 1) {
                printf("Registration rejected: Password is too Weak.\n");
                continue;
            }
            registerUser(&newUser, pwd);

        } else if (choice == 2) {
            char name[30], pwd[50];
            printf("Enter username: ");
            fgets(name, sizeof(name), stdin);
            trimNewline(name);

            printf("Enter password: ");
            fgets(pwd, sizeof(pwd), stdin);
            trimNewline(pwd);

            validateLogin(name, pwd);

        } else if (choice == 3) {
            viewLoginReport();

        } else if (choice == 4) {
            printf("Exiting...\n");
            break;

        } else {
            printf("Please choose between 1 and 4.\n");
        }
    }

    return 0;
}

// STORAGE CLASS: definitions for extern shared security config
const int MAX_ATTEMPTS = 3;
const int MIN_PASSWORD_LENGTH = 8;
