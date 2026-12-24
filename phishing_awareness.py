

def show_tips():
    print("\n--- HOW TO SPOT PHISHING ---")
    tips = [
        "Urgent or scary message ('Account blocked in 2 hours!')  -> be careful",
        "Sender address looks strange (help@secure-sbi-alerts.top) -> be careful",
        "Link does not match the real website                     -> do not click",
        "Asks for OTP, PIN or password                            -> NEVER share",
        "Spelling mistakes and 'Dear Customer'                    -> likely fake",
    ]
    for number, tip in enumerate(tips, start=1):   # numbers the tips 1, 2, 3...
        print(number, tip)
    print("\nGolden rule: you never need an OTP or PIN to RECEIVE money.")


def check_link():
    link = input("\nPaste a link to check: ").strip().lower()
    problems = []                                   # we collect every problem here

    if not link.startswith("https://"):
        problems.append("No HTTPS (no padlock)")
    if "@" in link:
        problems.append("Contains '@' (a trick to hide the real site)")

    # Get only the website part: http://abc.com/login  ->  abc.com
    website = link.split("//")[-1].split("/")[0]

    if website.replace(".", "").isdigit():
        problems.append("Uses numbers (IP address) instead of a name")
    if website.count("-") >= 2:
        problems.append("Too many hyphens in the website name")
    if website.endswith((".xyz", ".top", ".click", ".tk")):
        problems.append("Cheap domain ending that scammers like")
    for word in ["login", "verify", "update", "kyc", "secure"]:
        if word in link:
            problems.append(f"Pressure word '{word}' found")
            break                                   # one warning is enough

    if len(problems) == 0:
        print("RESULT: Looks OK. For banking, still type the address yourself.")
    elif len(problems) == 1:
        print("RESULT: SUSPICIOUS. Do not enter a password.")
    else:
        print("RESULT: LIKELY FAKE. Do not open it!")
    for problem in problems:
        print("  -", problem)

 
def quiz():
    # Each question: (question, [options], correct letter)
    questions = [
        ("SMS: 'Your KYC expires today, click here.' What do you do?",
         ["Click fast", "Open the official app yourself", "Send your OTP"], "b"),
        ("A caller asks for your OTP to give you a refund. This is:",
         ["Normal", "Phishing (vishing)", "A survey"], "b"),
        ("Best protection if your password is stolen?",
         ["Two-factor authentication", "Ignore it", "Use a shorter password"], "a"),
    ]
    score = 0
    for question, options, answer in questions:
        print("\n" + question)
        for letter, text in zip("abc", options):    # pairs a,b,c with the options
            print(f"  {letter}) {text}")
        if input("Your answer (a/b/c): ").strip().lower() == answer:
            print("Correct!")
            score += 1
        else:
            print("Wrong. Correct answer is:", answer)
    print(f"\nYour score: {score} / {len(questions)}")


# ---------------- MAIN MENU (repeats until you choose 0) ----------------
while True:
    print("\n===== PHISHING AWARENESS =====")
    print("1. Tips to spot phishing")
    print("2. Check a link")
    print("3. Take the quiz")
    print("0. Exit")
    choice = input("Choose: ").strip()

    if choice == "1":
        show_tips()
    elif choice == "2":
        check_link()
    elif choice == "3":
        quiz()
    elif choice == "0":
        print("Bye! Stay safe online.")
        break
    else:
        print("Please type 0, 1, 2 or 3.")