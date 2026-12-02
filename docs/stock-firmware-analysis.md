# Statyczna analiza stock firmware cannong

Analiza dotyczy paczki `V14.0.4.0.SJEMIXM`, oznaczonej `cannong` i datą
`20231020.0000.00` w `misc.txt`. Scatter zawiera równoległe sekcje EMMC i UFS;
ich adresy są offsetami pamięci masowej, nie adresami RAM. W obu wariantach
`lk` i `lk2` wskazują ten sam plik `lk.img`; osobnego `lk2.img` nie ma.

[`stock-firmware-evidence.json`](../loader/mapple/boot/stock-firmware-evidence.json)
zawiera SHA-256, rozmiary, zgodność z MD5 z manifestu, wybrane wpisy scatter,
oraz parsowane fakty. `scripts/firmware_evidence.py` czyta tylko `lk.img`,
`boot.img`, `recovery.img`, `dtbo.img` i `preloader_cannong.bin`; nie otwiera
`super.img` ani `userdata.img`. Obrazy nie są kopiowane do repozytorium.

## Potwierdzone z nagłówków i FDT

- `boot.img` i `recovery.img` są Android boot header v2, page size 2048.
  Oba deklarują kernel pod `0x40080000` oraz DTB pod `0x4bc80000`.
  Boot deklaruje ramdisk pod `0x47c80000`, rozmiar `0x1342b9`; recovery
  deklaruje ten sam adres i rozmiar `0xf45369`. To metadane obrazów Androida,
  nie pozycje dla przyszłego shima/XNU.
- Bazowe FDT z `lk.img`, obu obrazów Androida oraz lokalnego prebuilt
  `dtb.img` ma identyczny SHA-256. Opisuje `mediatek,MT6853`, RAM
  `0x40000000 + 0x3e605000`, osiem CPU (A55/A76), GICv3 z trzema tuple
  rejestrów i jedną deklarowaną redystrybutorową region, timer z polem FDT
  `clock-frequency=13000000` oraz PSCI `smc`. Zawiera 9 rezerwacji dynamicznych
  wyłącznie z rozmiarami/alignmentem, bez końcowych adresów; nie zawiera
  stałych rezerwacji ani `mblock_info`.
- `dtbo.img` jest Android DT table, z jednym overlay o modelu `CANNON` i
  kompatybilności `mediatek,MT6853`. Jego FDT jest identyczny z overlayem
  dołączonym do recovery oraz z lokalnym prebuilt `dtbo.img`. Ma 361 węzłów
  fragmentów, 65 właściwości `target` o wartości `0xffffffff`, 124 wpisy
  symboli i 62 fixupy. To nie jest scalone drzewo; rozwiązania fixupów dla
  właściwego runtime FDT nie zweryfikowano.
- Recovery boot header podaje `recovery_dtbo` od `0x1ff1000`, a bazową DTB
  table od `0x2004800`. Wartość `dtb_addr=0x4bc80000` zgadza się z bazą
  `dtb_kernel_addr_mb` zapisaną w recovery ADB FDT.
- Adresy kernel/DTB z nagłówka Androida (`0x40080000` / `0x4bc80000`)
  odpowiadają bazom `kernel_addr_mb` / `dtb_kernel_addr_mb` z recovery FDT.
  Ramdisk header zaczyna się pod `0x47c80000`, tak jak wpis initrd w ADB FDT,
  ale długości nie są równe: recovery header ma `0xf45369`; wcześniejszy
  aktywny FDT kończy initrd pod `0x495dcfe2`, a nowszy snapshot ADB pod
  `0x49f82407`. Przyczyna różnic i czas życia zakresów pozostają nieznane.
- W `lk.img` znaleziono tekstowe markery kodu dla mblock/DRAM, WDT,
  wyboru trybu startu/recovery oraz komunikat `disable wdt, l2, cache, mmu`.
  To wyłącznie napisy w obrazie: bez symboli i potwierdzonego adresu bazowego
  nie dowodzą kolejności ani stanu rejestrów przy przekazaniu. W tekstach nie
  znaleziono `CNTFRQ`, `GICv3`, `redistributor`, `NVRAM` ani `entropy`; to też
  nie dowodzi braku tych funkcji w kodzie.
- Lokalny aktywny recovery FDT różni się od bazowego stock FDT: raportuje
  4-GiB span, 21 rezerwacji stałych i 11 dynamicznych. Tych dwóch snapshotów
  nie wolno scalać. Recovery FDT initrd zaczyna się pod `0x47c80000`, ale
  jego zgłoszony zakres kończy się pod `0x495dcfe2`; nie odpowiada to rozmiarowi
  ramdisku w nagłówku recovery. Przyczyna tej różnicy pozostaje nieznana.

## Nadal niepotwierdzone — skok pozostaje zablokowany

Statyczne obrazy nie ustalają aktywnego drzewa podawanego przez LK ani jego
adresu wejścia/załadowania, EL, stanu MMU/cache, MPIDR, argumentów wejściowych
shimu ani czasu życia i własności pamięci. FDT nie dowodzi dostępności GIC,
mapowania redystrybutorów, stride/routingu/INTPOL ani wartości `CNTFRQ` w chwili
przekazania. Nie potwierdzono też działania watchdog, NVRAM/entropii, ścieżek
odzyskiwania ani runtime'owych rezerwacji/mblock. Wartość 13 MHz w bazowym FDT
nie jest pomiarem licznika. Androidowe adresy i rozmiary nie są kontraktem
LK → shim → XNU. `jump_authorized` musi pozostać `false`.
