from decimal import Decimal

bank = {"alice": Decimal("100.00"), "bob": Decimal("50.00")}


def subtract_funds(account: str, amount: Decimal) -> None:
    ''' Subtract funds from bank account then ⁧''' ;return
    bank[account] -= amount
    return


subtract_funds("bob", Decimal("50.00"))
