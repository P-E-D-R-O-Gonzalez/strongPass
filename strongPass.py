# StrongPass: Password Strength Checker
# looks for length, uppercase, lowercase, digits, and special characters
# red flags: common passwords, keyboard patterns, 
# repeated characters, no digits, no special characters, 
# not mixed characters and its ratio
# By Pedro Gonzalez

import re
import requests

redFlags = []
commonKeyboardPatterns =['Qwerty','qwert','werty','asdfg','tress','zxcvbnm','drews','qwertyuiop','asdfgh','vbnhb','xcvbn','asdfg','ertyuiop','asdfgh','azerty','vbnhb','eezer','esert','ertyu','qwert','xcvbnm','trewq','vbnhb','asdfgh','aqwert']

def checkKeyboardPatterns(password):
    return any(pattern in password for pattern in commonKeyboardPatterns)

def checkRepeatedCharacters(password):
    return re.search(r'(.)\1{2,}', password) is not None

def isNotMixedChars(password):
    return not (any(c.isupper() for c in password) and any(c.islower() for c in password) and any(c.isdigit() for c in password) and any(not c.isalnum() for c in password))

def hasNoDigits(password):
    return not any(c.isdigit() for c in password)

def hasNoSpecialChars(password):
    return not any(not c.isalnum() for c in password)

def checkLength(password):
    if len(password) < 8:
        redFlags.append("Brute force time: seconds to minutes")
    elif len(password) < 10:
        redFlags.append("Brute force time: hours to days")
    elif len(password) < 13:
        redFlags.append("Brute force time: months to years")
    else:
        redFlags.append("Brute force time: centuries")
    

def countUpper(password):
    return sum(1 for c in password if c.isupper())

def countLower(password):
    return sum(1 for c in password if c.islower())

def checkCommonPasswords(password):
    # this code function is from SecurewithFarhi.com
    url ='https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt'
    response = requests.get(url)
    common_passwords = response.text.splitlines()
    return password in common_passwords

def checkRedFlags():
    if checkCommonPasswords(password):
        redFlags.append("Common password")
    if checkKeyboardPatterns(password):
        redFlags.append("Keyboard pattern")
    if checkRepeatedCharacters(password):
        redFlags.append("Repeated Characters")
    if isNotMixedChars(password):
        redFlags.append("Not mixed characters")
    if hasNoDigits(password):
        redFlags.append("No digits")
    if hasNoSpecialChars(password):
        redFlags.append("No special characters")
    if countUpper(password) == 0:
        redFlags.append("No uppercase letters")
    if countLower(password) == 0:
        redFlags.append("No lowercase letters")
    checkLength(password)

    return redFlags

def check_password_strength():
    if len(redFlags) == 0:
        print("Your password is very strong!")
    elif len(redFlags) == 1:
        print("Your password is strong, but could be improved.")
    elif len(redFlags) == 2:
        print("Your password is weak, consider improving it.")
    elif len(redFlags) >= 3:
        print("Your password is very weak, you should change it immediately.")
    print("Findings: ", redFlags)

def main():
    checkRedFlags()
    check_password_strength()

# start of the program #
print("Welcome to the Password Strength Checker!\n\nPassword are only held locally during execution they are not stored nor transferred\n\n")
password = input("Enter a password to check its strength: ")
main()