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
- W `lk.img` znaleziono tekstowe markery dla mblock/DRAM, WDT i wyboru trybu
  startu/recovery. Dezasemblacja surowego stubu pod offsetem `0x200` potwierdza
  wczesny kod ARM32: odczyt CP15 SCTLR, wyczyszczenie bitów z maski `0xb005`,
  ustawienie `0x2`, kopiowanie `0x164cac` bajtów do `0x4c400000`, skok do
  `0x4c400080` i BLX do skopiowanego C entry (`0x4c426590` przy mapowaniu
  wywnioskowanym z kodu kopiującego); przed wejściem C ustawia bankowane stosy
  trybów IRQ/FIQ/ABT/UND/SYS/SVC. Nie ustala to EL. To wczesny stub, nie
  końcowy skok LK do Linuksa. Komunikat `disable wdt, l2, cache, mmu` pozostaje
  napisem; finalna sekwencja watchdog/L2/MMU/cache, `x0`–`x3`, EL oraz PSCI/SMC
  nie są potwierdzone. W tekstach nie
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

## Relokacje, SMC i marker shima

Plikowy `__TEXT` VMA kernela z artefaktu `46735861196` jest równy
`VM_KERNEL_LINK_ADDRESS` (`0xfffffff007004000`), ale nie dowodzi runtime
slide 0. XNU 8796.141.3 wylicza slide z runtime adresu nagłówka; statyczna
ścieżka rebase używa `__thread_starts`, gdy ta sekcja nie jest pusta. Przy
potwierdzonym runtime slide 0 wpisy `LC_DYSYMTAB` typu `ARM64_RELOC_UNSIGNED`,
8 bajtów, nie wymagają przeliczenia. Nieznany runtime slide i każdy slide
niezerowy pozostają niezakwalifikowane.

Dezasemblacja Thumb wykazała osiem `SMC #0` pod offsetami `0x25e74`, `0x25e8a`,
`0x25eac`, `0x25ec4`, `0x25eda`, `0x25ef0`, `0x25f08` i `0x3bf0e`. Przy pierwszych
siedmiu `r0` jest ustawiane na `0x82000120`; ostatnie wywołanie jest generycznym
helperem, którego sprawdzony caller przekazuje `0x82000115`. Nie ustala to celu
tych usług ani związku z końcowym skokiem; nie potwierdza PSCI, przejścia EL ani
końcowych argumentów wejściowych. Napisy `lk_jump64`, `boot_linux` i
`disable wdt, l2, cache, mmu` nie wystarczają do przypisania instrukcji skoku.

W surowym obrazie napisy `lk_jump64`, `boot_linux`, `[LK]jump to K64 %x` i
`smc jump` są przy offsetach `0xa3228`, `0xa3234`, `0xa3638` i `0xa3650`;
`boot_linux` pod `0xa4964` jest podciągiem większego tekstu
`ABCDEFGHIJKLMNOPQRSTUVWXYZ456789boot_linux_fdt` zaczynającego się pod
`0xa4944`, nie osobnym symbolem/funkcją. To offsety danych, nie adresy funkcji.
Wymuszony disassembly Thumb w tych miejscach pokazuje tekst, nie funkcję
wykonującą skok. Nie udało się wiarygodnie powiązać tych napisów z końcowym
`bx`/`blx` ani ustalić rejestru celu; końcowy transfer pozostaje poza granicą
potwierdzonego dowodu.

W otoczeniu znajdują się też komunikat o nieudanym wejściu do EL1 (`0xa365c`)
i komunikaty parsera Android boot image, np. `mboot_android_load_bootimg_hdr`
(`0x7c0a4`) oraz `mboot_android_load_img_hdr` (`0x7c900`). Bezpośrednie
wyszukanie 32-bitowych sekwencji little-endian do tych offsetów, także
niewyrównanych, oraz adresów wynikających z mapowania kopii wczesnego stubu,
nie znalazło bezpośrednich trafień. Nie rozstrzyga to odwołań PC-relative ani
pośrednich. Wymuszony disassembly Thumb w obszarze napisów dekoduje tekst, nie
kod funkcji. Potwierdza to obecność nazw i kodu
parsera Androida w obrazie, lecz nie ich osiągalność, liczbę modułów ani relację
sterowania z końcowym skokiem. Dokładne miejsce branch, cel i argumenty nadal
są nieustalone.

Shim jest budowany, lecz `cannong_handoff_ready` pozostaje zerem, a diagnostyka
trafia tylko do BSS. Recovery FDT daje kandydata UART: `console=ttyS0,921600n1`
oraz węzły `mediatek,mt6577-uart` pod `0x11002000` i `0x11003000`; brak
`stdout-path` i aliasu serial, więc mapowanie `ttyS0` pozostaje niepewne. Nie
potwierdzono pinów ani nie ma writer-a UART w shimie. Proponowany tekstowy
marker `CN-SHIM:v1:<stage>` może iść tą konsolą dopiero po kwalifikacji
mapowania, clocków i TX. Blok `mediatek,pstore` (`0x4d010000`, `0xe0000`,
`no-map`) jest już zarezerwowany i nie jest scratch. Fastboot `fetch` nie
działa, więc odczyt RAM po resecie też nie jest dostępny. Szczegóły są w
[`boot-preparation.md`](boot-preparation.md).
