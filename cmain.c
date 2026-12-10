#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>

#define MAX_USERS 100
#define NAME_SIZE 50
#define PASS_SIZE 50
#define ANSWER_SIZE 50
#define LOG_SIZE 200

/* extern: shared security configuration */
extern int MAX_FAILED_ATTEMPTS;

/* union: stores one alternative authentication method at a time */
typedef union {
    unsigned long long securityAnswerHash;
    int otpCode;
} AuthData;

/* structures required by the project */
typedef struct {
    char username[NAME_SIZE];
    unsigned long long passwordHash;
    unsigned long long salt;
    unsigned long long securityAnswerHash;
    int authType;
    int failedAttempts;
    int isLocked;
    int isLoggedIn;
} AccountStatus;

typedef struct {
    char username[NAME_SIZE];
    unsigned long long passwordHash;
    unsigned long long salt;
    unsigned long long securityAnswerHash;
    int authType;
    AccountStatus status;
} User;

typedef struct {
    char username[NAME_SIZE];
    char activity[40];
    char timestamp[25];
    int attemptNumber;
} LoginAttempt;

/* arrays */
User users[MAX_USERS];
LoginAttempt loginAttempts[LOG_SIZE];
int loginAttemptCount = 0;

/* function declarations */
void readInput(char *text, int size);
unsigned long long hashText(const char *text);
unsigned long long hashPassword(const char *password, unsigned long long salt);
int checkPasswordStrength(const char *password);
int registerUser(User users[], int *count);
int validateLogin(User *user, const char *password);
void lockAccount(User *user);
void recordFailure(User *user);
void loginUser(User users[], int count);
void saveUsers(User users[], int count);
int loadUsers(User users[]);
void logActivity(const char *username, const char *activity);
void displayReport(void);
void displayUsers(User users[], int count);

/* simple educational hash only; not suitable for real-world password storage */
unsigned long long hashText(const char *text)
{
    unsigned long long hash;
    int i;

    hash = 14695981039346656037ULL;
    for (i = 0; text[i] != '\0'; i++) {
        hash ^= (unsigned char)text[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

/* combine password with a user-specific salt consistently */
unsigned long long hashPassword(const char *password, unsigned long long salt)
{
    char combined[PASS_SIZE + 40];
    sprintf(combined, "%s%llu", password, salt);
    return hashText(combined);
}

void readInput(char *text, int size)
{
    if (fgets(text, size, stdin) != NULL) {
        text[strcspn(text, "\n")] = '\0';
    } else {
        text[0] = '\0';
    }
}

int checkPasswordStrength(const char *password)
{
    int upper, lower, digit, special, i, score;
    auto int length;

    upper = lower = digit = special = score = 0;
    length = (int)strlen(password);

    if (length >= 8) score++;

    for (i = 0; password[i] != '\0'; i++) {
        unsigned char ch;
        ch = (unsigned char)password[i];
        if (isupper(ch)) upper = 1;
        else if (islower(ch)) lower = 1;
        else if (isdigit(ch)) digit = 1;
        else special = 1;
    }

    score += upper + lower + digit + special;

    printf("\nPassword Strength: ");
    if (length < 8 || score <= 2) {
        printf("WEAK\n");
        return 1;
    } else if (score <= 4) {
        printf("MEDIUM\n");
        return 2;
    }

    printf("STRONG\n");
    return 3;
}

void saveUsers(User userList[], int count)
{
    FILE *fp;

    fp = fopen("users.dat", "wb");
    if (fp == NULL) {
        printf("Error: Could not save user records.\n");
        return;
    }

    fwrite(userList, sizeof(User), count, fp);
    fclose(fp);
}

int loadUsers(User userList[])
{
    FILE *fp;
    int count;

    fp = fopen("users.dat", "rb");
    if (fp == NULL) return 0;

    count = (int)fread(userList, sizeof(User), MAX_USERS, fp);
    fclose(fp);
    return count;
}

void logActivity(const char *username, const char *activity)
{
    FILE *fp;
    LoginAttempt entry;
    time_t now;
    struct tm *timeInfo;

    fp = fopen("activity.txt", "a");
    if (fp == NULL) {
        printf("Warning: Could not open activity log.\n");
        return;
    }

    now = time(NULL);
    timeInfo = localtime(&now);

    memset(&entry, 0, sizeof(entry));
    strncpy(entry.username, username, NAME_SIZE - 1);
    strncpy(entry.activity, activity, sizeof(entry.activity) - 1);
    if (timeInfo != NULL)
        strftime(entry.timestamp, sizeof(entry.timestamp), "%Y-%m-%d %H:%M:%S", timeInfo);
    else
        strcpy(entry.timestamp, "time-unavailable");

    loginAttemptCount++;
    entry.attemptNumber = loginAttemptCount;

    if (loginAttemptCount <= LOG_SIZE)
        loginAttempts[loginAttemptCount - 1] = entry;

    fprintf(fp, "%d | %s | %s | %s\n",
            entry.attemptNumber, entry.timestamp, entry.username, entry.activity);
    fclose(fp);
}

void lockAccount(User *user)
{
    if (user->status.failedAttempts >= MAX_FAILED_ATTEMPTS &&
        user->status.isLocked == 0) {
        user->status.isLocked = 1;
        printf("\nACCOUNT LOCKED! Maximum failed attempts reached.\n");
        logActivity(user->username, "ACCOUNT LOCKED");
    }
}

void recordFailure(User *user)
{
    user->status.failedAttempts++;
    printf("\nIncorrect credentials. Failed attempts: %d/%d\n",
           user->status.failedAttempts, MAX_FAILED_ATTEMPTS);
    logActivity(user->username, "FAILED LOGIN");
    lockAccount(user);
}

int validateLogin(User *user, const char *password)
{
    static int totalFailedLogins = 0;
    totalFailedLogins++;

    if (user->status.isLocked) {
        printf("\nThis account is locked.\n");
        return 0;
    }

    if (hashPassword(password, user->salt) == user->passwordHash) {
        user->status.failedAttempts = 0;
        printf("\nPassword verified successfully!\n");
        return 1;
    }

    recordFailure(user);
    return 0;
}

int registerUser(User userList[], int *count)
{
    char password[PASS_SIZE];
    char answer[ANSWER_SIZE];
    int i;
    User *newUser;
    AuthData auth;

    if (*count >= MAX_USERS) {
        printf("\nUser limit reached!\n");
        return 0;
    }

    newUser = &userList[*count];

    printf("\n========== USER REGISTRATION ==========\n");
    printf("Enter username: ");
    readInput(newUser->username, NAME_SIZE);

    if (strlen(newUser->username) == 0) {
        printf("Username cannot be empty.\n");
        return 0;
    }

    for (i = 0; i < *count; i++) {
        if (strcmp(userList[i].username, newUser->username) == 0) {
            printf("Username already exists!\n");
            return 0;
        }
    }

    printf("Enter password: ");
    readInput(password, PASS_SIZE);

    if (strlen(password) == 0 || checkPasswordStrength(password) != 3) {
        printf("Registration cancelled. Please use a strong password.\n");
        return 0;
    }

    newUser->salt = hashText(newUser->username);
    newUser->passwordHash = hashPassword(password, newUser->salt);

    printf("Enter security question answer: ");
    readInput(answer, ANSWER_SIZE);
    if (strlen(answer) == 0) {
        printf("Security answer cannot be empty.\n");
        return 0;
    }

    auth.securityAnswerHash = hashText(answer);
    newUser->securityAnswerHash = auth.securityAnswerHash;
    newUser->authType = 1;

    memset(&newUser->status, 0, sizeof(AccountStatus));
    strcpy(newUser->status.username, newUser->username);
    newUser->status.passwordHash = newUser->passwordHash;
    newUser->status.salt = newUser->salt;
    newUser->status.securityAnswerHash = newUser->securityAnswerHash;
    newUser->status.authType = newUser->authType;

    (*count)++;
    saveUsers(userList, *count);
    logActivity(newUser->username, "REGISTERED");
    printf("\nRegistration successful!\n");
    return 1;
}

void loginUser(User userList[], int count)
{
    char username[NAME_SIZE];
    char password[PASS_SIZE];
    char answer[ANSWER_SIZE];
    User *currentUser;
    int i;

    currentUser = NULL;

    printf("\n========== USER LOGIN ==========\n");
    printf("Enter username: ");
    readInput(username, NAME_SIZE);
    printf("Enter password: ");
    readInput(password, PASS_SIZE);

    for (i = 0; i < count; i++) {
        if (strcmp(userList[i].username, username) == 0) {
            currentUser = &userList[i];
            break;
        }
    }

    if (currentUser == NULL) {
        printf("\nUser not found!\n");
        logActivity(username, "UNKNOWN USER LOGIN");
        return;
    }

    if (!validateLogin(currentUser, password)) {
        saveUsers(userList, count);
        return;
    }

    printf("Enter security question answer: ");
    readInput(answer, ANSWER_SIZE);

    if (hashText(answer) != currentUser->securityAnswerHash) {
        printf("\nSecurity answer incorrect!\n");
        recordFailure(currentUser);
        saveUsers(userList, count);
        return;
    }

    currentUser->status.isLoggedIn = 1;
    printf("\nLOGIN SUCCESSFUL! Welcome, %s.\n", username);
    logActivity(username, "SUCCESSFUL LOGIN");
    currentUser->status.isLoggedIn = 0;
    saveUsers(userList, count);
}

void displayUsers(User userList[], int count)
{
    int i;

    printf("\n========== REGISTERED USERS ==========\n");
    if (count == 0) {
        printf("No registered users.\n");
        return;
    }

    for (i = 0; i < count; i++) {
        printf("\nUsername: %s", userList[i].username);
        printf("\nAccount Status: %s",
               userList[i].status.isLocked ? "LOCKED" : "ACTIVE");
        printf("\nFailed Attempts: %d\n",
               userList[i].status.failedAttempts);
    }
}

void displayReport(void)
{
    FILE *fp;
    char line[LOG_SIZE];

    fp = fopen("activity.txt", "r");
    printf("\n========== LOGIN ACTIVITY REPORT ==========\n");

    if (fp == NULL) {
        printf("No activity records found.\n");
        return;
    }

    while (fgets(line, sizeof(line), fp) != NULL)
        printf("%s", line);

    fclose(fp);
}

int main(void)
{
    int count, choice;
    char choiceText[20];

    count = loadUsers(users);

    do {
        printf("\n==============================================\n");
        printf("   PASSWORD SECURITY AND AUTHENTICATION SYSTEM\n");
        printf("==============================================\n");
        printf("1. Register User\n");
        printf("2. User Login\n");
        printf("3. Display Registered Users\n");
        printf("4. Login Activity Report\n");
        printf("5. Exit\n");
        printf("Enter your choice: ");

        readInput(choiceText, sizeof(choiceText));
        if (sscanf(choiceText, "%d", &choice) != 1) {
            printf("Invalid input! Enter a number from 1 to 5.\n");
            choice = 0;
            continue;
        }

        switch (choice) {
            case 1:
                registerUser(users, &count);
                break;
            case 2:
                loginUser(users, count);
                break;
            case 3:
                displayUsers(users, count);
                break;
            case 4:
                displayReport();
                break;
            case 5:
                printf("\nThank you for using our system!\n");
                break;
            default:
                printf("\nInvalid choice! Try again.\n");
        }
    } while (choice != 5);

    return 0;
}

/* extern: shared security configuration definition */
int MAX_FAILED_ATTEMPTS = 3;
