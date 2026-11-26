#include <stdio.h>

extern int price_original(int quantity);
extern int price_entry_5(int quantity);
extern int price_entry_14(int quantity);

int main(void)
{
    const int quantity = 2;
    const int original = price_original(quantity);
    const int via_5 = price_entry_5(quantity);
    const int via_14 = price_entry_14(quantity);

    printf("Original                  %d centimes\n", original);
    printf("Hook, entree de 5 octets  %d centimes\n", via_5);
    printf("Hook, entree de 14 octets %d centimes\n", via_14);
    return !(original == 4500 && via_5 == 4400 && via_14 == 4400);
}
