/**
 * @file LinuxLoader.c
 * Minimal release SM8975/Qcom EFI Loader (BootMenu.efi).
 *
 * Behavior:
 *   - Normal boot (no Vol-Down within 1000 ms):
 *       Silently loads and starts resident \efisp\MemPatchDrv.efi from the
 *       same FAT volume (qmcs), then returns EFI_WARN_STALE_DATA to hand off
 *       to native abl LinuxLoader.
 *   - Holding Volume Down:
 *       Enters Superfastboot directly (minimal on-device screen: "FASTBOOTMODE"
 *       and a single "Exit" option; host exit via `fastboot oem exit`).
 *       Exiting returns EFI_WARN_STALE_DATA to native Android without loading
 *       the resident driver.
 */

#include "AutoGen.h"
#include "LinuxLoaderLib.h"

#include <FastbootLib/FastbootMain.h>
#include <Guid/FileInfo.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PartitionTableUpdate.h>
#include <Library/StackCanary.h>
#include <Library/ThreadStack.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/SimpleTextInEx.h>

#define DEFAULT_STACK_CHK_GUARD  0xc0c0c0c0
#define VOL_DOWN_WINDOW_MS       1000
#define KEY_POLL_INTERVAL_MS     20
#define RESIDENT_DRIVER_PATH     L"\\efisp\\MemPatchDrv.efi"
#define NATIVE_FALLBACK_STATUS   EFI_WARN_STALE_DATA

#ifndef SCAN_PAGE_DOWN
#define SCAN_PAGE_DOWN           0x000A
#endif
#define QCOM_SCAN_VOL_DOWN       0x0105

/* Volatile boot-session guard: prevents double execution within one boot. */
STATIC CONST EFI_GUID mBootMenuSessionGuardGuid = {
  0x7c41a8e2, 0x3b19, 0x4d77,
  { 0x91, 0x2f, 0x60, 0x8a, 0x5c, 0x31, 0x4e, 0x77 }
};

STATIC EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *mInputEx = NULL;
STATIC BOOLEAN                            mInputExChecked = FALSE;

STATIC
EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *
GetInputEx (
  VOID
  )
{
  EFI_STATUS  Status;

  if (mInputExChecked) {
    return mInputEx;
  }
  mInputExChecked = TRUE;
  if (gST == NULL || gST->ConsoleInHandle == NULL) {
    return NULL;
  }
  Status = gBS->HandleProtocol (gST->ConsoleInHandle,
                                &gEfiSimpleTextInputExProtocolGuid,
                                (VOID **)&mInputEx);
  if (EFI_ERROR (Status)) {
    mInputEx = NULL;
  }
  return mInputEx;
}

STATIC
BOOLEAN
ReadRawKey (
  OUT EFI_INPUT_KEY  *OutKey
  )
{
  EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL  *InputEx;
  EFI_KEY_DATA                        KeyData;
  EFI_INPUT_KEY                       Key;
  EFI_STATUS                          Status;

  OutKey->ScanCode    = SCAN_NULL;
  OutKey->UnicodeChar = CHAR_NULL;

  InputEx = GetInputEx ();
  if (InputEx != NULL) {
    ZeroMem (&KeyData, sizeof (KeyData));
    Status = InputEx->ReadKeyStrokeEx (InputEx, &KeyData);
    if (!EFI_ERROR (Status) &&
        (KeyData.Key.ScanCode != SCAN_NULL || KeyData.Key.UnicodeChar != CHAR_NULL)) {
      *OutKey = KeyData.Key;
      return TRUE;
    }
  }

  if (gST != NULL && gST->ConIn != NULL) {
    ZeroMem (&Key, sizeof (Key));
    Status = gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
    if (!EFI_ERROR (Status) &&
        (Key.ScanCode != SCAN_NULL || Key.UnicodeChar != CHAR_NULL)) {
      *OutKey = Key;
      return TRUE;
    }
  }

  return FALSE;
}

STATIC
VOID
DrainKeys (
  VOID
  )
{
  EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL  *InputEx = GetInputEx ();
  EFI_INPUT_KEY                       Dummy;
  UINTN                               Guard = 0;

  while (Guard < 64 && ReadRawKey (&Dummy)) {
    Guard++;
  }
  if (InputEx != NULL) {
    (VOID)InputEx->Reset (InputEx, FALSE);
  }
  if (gST != NULL && gST->ConIn != NULL) {
    (VOID)gST->ConIn->Reset (gST->ConIn, FALSE);
  }
}

STATIC
VOID
WaitTick (
  IN EFI_EVENT  TimerEvent OPTIONAL,
  IN UINT32     Ms
  )
{
  UINTN  Idx;

  if (TimerEvent != NULL) {
    if (!EFI_ERROR (gBS->WaitForEvent (1, &TimerEvent, &Idx))) {
      return;
    }
  }
  gBS->Stall ((UINTN)Ms * 1000);
}

STATIC
BOOLEAN
DetectVolDownSilent (
  IN UINT32  TimeoutMs
  )
{
  EFI_EVENT      Timer = NULL;
  EFI_STATUS     Status;
  EFI_INPUT_KEY  Key;
  UINT32         Elapsed = 0;
  BOOLEAN        Detected = FALSE;

  Status = gBS->CreateEvent (EVT_TIMER, TPL_CALLBACK, NULL, NULL, &Timer);
  if (!EFI_ERROR (Status) && Timer != NULL) {
    Status = gBS->SetTimer (Timer, TimerPeriodic,
                            (UINT64)KEY_POLL_INTERVAL_MS * 10000ULL);
    if (EFI_ERROR (Status)) {
      gBS->CloseEvent (Timer);
      Timer = NULL;
    }
  } else {
    Timer = NULL;
  }

  while (Elapsed < TimeoutMs) {
    if (ReadRawKey (&Key)) {
      if (Key.ScanCode == SCAN_DOWN ||
          Key.ScanCode == SCAN_PAGE_DOWN ||
          Key.ScanCode == QCOM_SCAN_VOL_DOWN) {
        Detected = TRUE;
        break;
      }
    }
    WaitTick (Timer, KEY_POLL_INTERVAL_MS);
    Elapsed += KEY_POLL_INTERVAL_MS;
  }

  if (Timer != NULL) {
    gBS->CloseEvent (Timer);
  }
  return Detected;
}

/**
 * Load and start \efisp\MemPatchDrv.efi from the same volume (qmcs) and leave
 * it resident in Boot Services memory. Uses FileDevicePath (with buffer fallback
 * keeping non-NULL DevicePath) to satisfy SM8975 CoreLoadImage checks.
 */
STATIC
VOID
ArmResidentDriver (
  IN EFI_HANDLE  ImageHandle
  )
{
  EFI_STATUS                       Status;
  EFI_LOADED_IMAGE_PROTOCOL        *Li = NULL;
  EFI_DEVICE_PATH_PROTOCOL         *Dp = NULL;
  EFI_HANDLE                       DrvHandle = NULL;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Sfs = NULL;
  EFI_FILE_PROTOCOL                *Root = NULL;
  EFI_FILE_PROTOCOL                *File = NULL;
  EFI_FILE_INFO                    *Info = NULL;
  UINTN                            InfoSize;
  VOID                             *Buf = NULL;
  UINTN                            ReadSize;

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid,
                                (VOID **)&Li);
  if (EFI_ERROR (Status) || Li == NULL || Li->DeviceHandle == NULL) {
    return;
  }

  Dp = FileDevicePath (Li->DeviceHandle, RESIDENT_DRIVER_PATH);
  if (Dp == NULL) {
    return;
  }

  Status = gBS->LoadImage (FALSE, ImageHandle, Dp, NULL, 0, &DrvHandle);
  if (EFI_ERROR (Status)) {
    if (!EFI_ERROR (gBS->HandleProtocol (Li->DeviceHandle,
                                         &gEfiSimpleFileSystemProtocolGuid,
                                         (VOID **)&Sfs)) &&
        Sfs != NULL &&
        !EFI_ERROR (Sfs->OpenVolume (Sfs, &Root)) && Root != NULL) {
      if (!EFI_ERROR (Root->Open (Root, &File, RESIDENT_DRIVER_PATH,
                                  EFI_FILE_MODE_READ, 0)) && File != NULL) {
        InfoSize = SIZE_OF_EFI_FILE_INFO + 256;
        Info = AllocateZeroPool (InfoSize);
        if (Info != NULL &&
            !EFI_ERROR (File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, Info)) &&
            Info->FileSize > 0 && Info->FileSize <= (4 * 1024 * 1024)) {
          ReadSize = (UINTN)Info->FileSize;
          Buf = AllocatePool (ReadSize);
          if (Buf != NULL && !EFI_ERROR (File->Read (File, &ReadSize, Buf))) {
            Status = gBS->LoadImage (FALSE, ImageHandle, Dp, Buf, ReadSize,
                                     &DrvHandle);
          }
          if (Buf != NULL) {
            FreePool (Buf);
          }
        }
        if (Info != NULL) {
          FreePool (Info);
        }
        File->Close (File);
      }
      Root->Close (Root);
    }
  }

  FreePool (Dp);

  if (!EFI_ERROR (Status) && DrvHandle != NULL) {
    Status = gBS->StartImage (DrvHandle, NULL, NULL);
    if (EFI_ERROR (Status)) {
      DEBUG ((EFI_D_ERROR, "Resident driver start failed: %r\n", Status));
      (VOID)gBS->UnloadImage (DrvHandle);
    }
  }
}

EFI_STATUS
EFIAPI
__attribute__ ((no_sanitize ("safe-stack")))
LinuxLoaderEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  VOID        *GuardMarker = NULL;

  (VOID)SystemTable;

  if (!EFI_ERROR (gBS->LocateProtocol ((EFI_GUID *)&mBootMenuSessionGuardGuid,
                                       NULL, &GuardMarker))) {
    return NATIVE_FALLBACK_STATUS;
  }
  {
    EFI_HANDLE  GuardHandle = NULL;
    (VOID)gBS->InstallProtocolInterface (&GuardHandle,
                                         (EFI_GUID *)&mBootMenuSessionGuardGuid,
                                         EFI_NATIVE_INTERFACE,
                                         NULL);
  }

  (VOID)gBS->SetWatchdogTimer (0, 0x10000, 0, NULL);

  Status = InitThreadUnsafeStack ();
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "InitThreadUnsafeStack failed: %r\n", Status));
    goto ExitFallback;
  }

  if (DetectVolDownSilent (VOL_DOWN_WINDOW_MS)) {
    Status = EnumeratePartitions ();
    if (!EFI_ERROR (Status)) {
      UpdatePartitionEntries ();
    }
    (VOID)FastbootInitialize ();
  } else {
    ArmResidentDriver (ImageHandle);
  }

ExitFallback:
  DrainKeys ();
  __stack_chk_guard = DEFAULT_STACK_CHK_GUARD;
  DeInitThreadUnsafeStack ();
  return NATIVE_FALLBACK_STATUS;
}
