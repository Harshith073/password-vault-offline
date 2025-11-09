"""
Password generator and strength meter utilities
"""
import random
import string
import re


class PasswordGenerator:
    """Generate secure random passwords"""

    def __init__(self):
        self.lowercase = string.ascii_lowercase
        self.uppercase = string.ascii_uppercase
        self.digits = string.digits
        self.symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"

    def generate(self, length: int = 16, use_uppercase: bool = True,
                use_lowercase: bool = True, use_digits: bool = True,
                use_symbols: bool = True) -> str:
        """
        Generate a random password

        Args:
            length: Password length
            use_uppercase: Include uppercase letters
            use_lowercase: Include lowercase letters
            use_digits: Include digits
            use_symbols: Include symbols

        Returns:
            Generated password
        """
        if length < 4:
            length = 4

        characters = ""
        password = []

        # Ensure at least one character from each selected category
        if use_lowercase:
            characters += self.lowercase
            password.append(random.choice(self.lowercase))

        if use_uppercase:
            characters += self.uppercase
            password.append(random.choice(self.uppercase))

        if use_digits:
            characters += self.digits
            password.append(random.choice(self.digits))

        if use_symbols:
            characters += self.symbols
            password.append(random.choice(self.symbols))

        # If no character set selected, default to all
        if not characters:
            characters = self.lowercase + self.uppercase + self.digits + self.symbols
            password = []

        # Fill the rest of the password length
        for _ in range(length - len(password)):
            password.append(random.choice(characters))

        # Shuffle to avoid predictable patterns
        random.shuffle(password)

        return ''.join(password)


class PasswordStrengthMeter:
    """Evaluate password strength"""

    @staticmethod
    def calculate_strength(password: str) -> dict:
        """
        Calculate password strength

        Args:
            password: Password to evaluate

        Returns:
            Dictionary with strength score, level, and feedback
        """
        if not password:
            return {
                'score': 0,
                'level': 'Very Weak',
                'color': 'red',
                'feedback': []
            }

        score = 0
        feedback = []

        # Length check
        length = len(password)
        if length >= 8:
            score += 20
        if length >= 12:
            score += 15
        if length >= 16:
            score += 15
        else:
            feedback.append("Use at least 16 characters for better security")

        # Character variety checks
        has_lowercase = bool(re.search(r'[a-z]', password))
        has_uppercase = bool(re.search(r'[A-Z]', password))
        has_digits = bool(re.search(r'\d', password))
        has_symbols = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password))

        variety_count = sum([has_lowercase, has_uppercase, has_digits, has_symbols])

        if has_lowercase:
            score += 10
        else:
            feedback.append("Add lowercase letters")

        if has_uppercase:
            score += 10
        else:
            feedback.append("Add uppercase letters")

        if has_digits:
            score += 10
        else:
            feedback.append("Add numbers")

        if has_symbols:
            score += 15
        else:
            feedback.append("Add special characters")

        # Bonus for variety
        if variety_count >= 3:
            score += 10
        if variety_count == 4:
            score += 10

        # Check for common patterns (penalty)
        common_patterns = [
            r'123', r'abc', r'qwerty', r'password', r'admin',
            r'000', r'111', r'aaa'
        ]
        for pattern in common_patterns:
            if re.search(pattern, password.lower()):
                score -= 15
                feedback.append("Avoid common patterns like '123' or 'abc'")
                break

        # Check for repeated characters (penalty)
        if re.search(r'(.)\1{2,}', password):
            score -= 10
            feedback.append("Avoid repeating characters")

        # Normalize score
        score = max(0, min(100, score))

        # Determine strength level
        if score < 30:
            level = 'Very Weak'
            color = 'red'
        elif score < 50:
            level = 'Weak'
            color = 'orange'
        elif score < 70:
            level = 'Moderate'
            color = 'yellow'
        elif score < 85:
            level = 'Strong'
            color = 'lightgreen'
        else:
            level = 'Very Strong'
            color = 'green'

        return {
            'score': score,
            'level': level,
            'color': color,
            'feedback': feedback[:3]  # Limit to top 3 suggestions
        }
