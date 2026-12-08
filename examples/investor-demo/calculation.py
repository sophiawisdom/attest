import csv

with open('/repo/invoices.csv') as source:
    invoices = csv.DictReader(source)
    total = sum(
        int(row['amount_usd']) for row in invoices
        if row['month'] == '2026-10'
        and row['kind'] == 'subscription'
        and row['status'] == 'settled'
    )
print(total)
