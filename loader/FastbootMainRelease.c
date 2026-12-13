/** @file FastbootMainRelease.c
 * Minimal release Fastboot main loop.
 * On-device screen shows ONLY "FASTBOOTMODE" and a single "Exit" option.
 */

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/Debug.h>
#include <Library/LinuxLoaderLib.h>
#include <Library/PcdLib.h>
#include <Library/StackCanary.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/EFIUsbDevice.h>
#include <Protocol/SimpleTextIn.h>
#include <Protocol/SimpleTextInEx.h>

#include "FastbootCmds.h"
#include "FastbootMain.h"
#include "UsbDescriptors.h"

#define USB_BUFF_SIZE USB_BUFFER_SIZE

/* Global fastboot data */
static FastbootDeviceData Fbd;
static USB_DEVICE_DESCRIPTOR_SET DescSet;
STATIC BOOLEAN mUsbConnected = FALSE;
STATIC BOOLEAN mUsbControllerActive = FALSE;

STATIC
CONST
struct {
  EFI_USB_BOS_DESCRIPTOR BosDescriptor;
  EFI_USB_USB_20_EXTENSION_DESCRIPTOR Usb2ExtDescriptor;
  EFI_USB_SUPERSPEED_USB_DESCRIPTOR SsUsbDescriptor;
  EFI_USB_SUPERSPEEDPLUS_USB_DESCRIPTOR SspUsbDescriptor;
} BinaryObjectStore = {
    {
        sizeof (EFI_USB_BOS_DESCRIPTOR),
        USB_DESC_TYPE_BOS,
        sizeof (BinaryObjectStore),
        3
    },
    {
        sizeof (EFI_USB_USB_20_EXTENSION_DESCRIPTOR),
        USB_DESC_TYPE_DEVICE_CAPABILITY,
        USB_DEV_CAP_TYPE_USB_20_EXTENSION,
        0x6
    },
    {
        sizeof (EFI_USB_SUPERSPEED_USB_DESCRIPTOR),
        USB_DESC_TYPE_DEVICE_CAPABILITY,
        USB_DEV_CAP_TYPE_SUPERSPEED_USB,
        0x00,
        0x0E,
        0x01,
        0x07,
        0x65
    },
    {
        sizeof (EFI_USB_SUPERSPEEDPLUS_USB_DESCRIPTOR),
        USB_DESC_TYPE_DEVICE_CAPABILITY,
        USB_DEV_CAP_TYPE_SUPERSPEEDPLUS_USB,
        0x00,
        0x00000001,
        0x1100,
        0x00,
        {0x000A4030, 0x000A40B0},
    }
};

FastbootDeviceData *GetFastbootDeviceData (VOID)
{
  return &Fbd;
}

STATIC VOID
DummyNotify (IN EFI_EVENT Event, IN VOID *Context)
{
}

STATIC EFI_STATUS FastbootUsbDeviceStart (VOID)
{
  EFI_STATUS Status;
  EFI_USB_BUS_SPEED UsbMaxSupportSpeed;
  UINTN UsbSpeedDataSize;
  USB_DEVICE_DESCRIPTOR *DevDesc;
  USB_DEVICE_DESCRIPTOR *SSDevDesc;
  VOID *Descriptors;
  VOID *SSDescriptors;
  EFI_EVENT UsbConfigEvt;
  EFI_GUID UsbDeviceProtolGuid = {
      0xd9d9ce48,
      0x44b8,
      0x4f49,
      {0x8e, 0x3e, 0x2a, 0x3b, 0x92, 0x7d, 0xc6, 0xc1}};
  EFI_GUID InitUsbControllerGuid = {
      0x1c0cffce,
      0xfc8d,
      0x4e44,
      {0x8c, 0x78, 0x9c, 0x9e, 0x5b, 0x53, 0xd, 0x36}};

  Status = gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, DummyNotify,
                               NULL, &InitUsbControllerGuid, &UsbConfigEvt);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Usb controller init event not signaled: %r\n", Status));
    return Status;
  } else {
    gBS->SignalEvent (UsbConfigEvt);
    gBS->CloseEvent (UsbConfigEvt);
  }

  Status = gBS->LocateProtocol (&UsbDeviceProtolGuid, NULL,
                                (VOID **)&Fbd.UsbDeviceProtocol);
  if (Status != EFI_SUCCESS) {
    DEBUG ((EFI_D_ERROR, "couldnt find USB device protocol, exiting now"));
    return Status;
  }

  Status = FastbootCmdsInit ();
  if (Status != EFI_SUCCESS) {
    DEBUG ((EFI_D_ERROR, "couldnt init fastboot , exiting"));
    return Status;
  }

  Status = BuildDefaultDescriptors (&DevDesc, &Descriptors, &SSDevDesc, &SSDescriptors);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Fastboot USB identity or descriptors unavailable: %r\n", Status));
    return Status;
  }
  UsbSpeedDataSize = sizeof (UsbMaxSupportSpeed);
  Status = gRT->GetVariable ((CHAR16 *)L"UsbfnMaxSpeed",
                             &gQcomTokenSpaceGuid,
                             NULL,
                             &UsbSpeedDataSize,
                             &UsbMaxSupportSpeed);

  if ((!EFI_ERROR (Status)) &&
      (UsbMaxSupportSpeed == UsbBusSpeedSuperPlus)) {
     SSDevDesc->BcdUSB = 0x0310;
  }

  DescSet.DeviceDescriptor = DevDesc;
  DescSet.Descriptors = Descriptors;
  DescSet.SSDeviceDescriptor = SSDevDesc;
  DescSet.SSDescriptors = SSDescriptors;
  DescSet.DeviceQualifierDescriptor = &DeviceQualifier;
  DescSet.BinaryDeviceOjectStore = (VOID *)&BinaryObjectStore;
  DescSet.StringDescriptorCount = 5;
  DescSet.StringDescritors = StrDescriptors;

  mUsbConnected = FALSE;
  mUsbControllerActive = FALSE;
  Status = Fbd.UsbDeviceProtocol->StartEx (&DescSet);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR,
            "Error start the usb device, cannot enter fastboot mode\n"));
    return EFI_NOT_STARTED;
  }
  mUsbControllerActive = TRUE;

  Status = Fbd.UsbDeviceProtocol->AllocateTransferBuffer (USB_BUFF_SIZE,
                                                          &Fbd.gRxBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR,
            "Error Allocate RX buffer, cannot enter fastboot mode\n"));
    return EFI_OUT_OF_RESOURCES;
  }

  Status = Fbd.UsbDeviceProtocol->AllocateTransferBuffer (USB_BUFF_SIZE,
                                                          &Fbd.gTxBuffer);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR,
            "Error Allocate TX buffer, cannot enter fastboot mode\n"));
    return EFI_OUT_OF_RESOURCES;
  }

  DEBUG ((EFI_D_INFO, "Fastboot: Processing commands\n"));

  return Status;
}

EFI_STATUS
FastbootUsbStopController (VOID)
{
  EFI_STATUS Status = EFI_SUCCESS;

  if (!mUsbControllerActive || Fbd.UsbDeviceProtocol == NULL) {
    mUsbControllerActive = FALSE;
    mUsbConnected = FALSE;
    return EFI_SUCCESS;
  }

  if (Fbd.UsbDeviceProtocol->Stop != NULL) {
    Status = Fbd.UsbDeviceProtocol->Stop ();
  }
  mUsbControllerActive = FALSE;
  mUsbConnected = FALSE;
  return Status;
}

EFI_STATUS
FastbootUsbDeviceStop (VOID)
{
  EFI_STATUS Status;
  EFI_STATUS FreeSt;

  /* Halt the peripheral controller before freeing DMA transfer buffers. */
  Status = FastbootUsbStopController ();

  if (Fbd.UsbDeviceProtocol != NULL && Fbd.gTxBuffer != NULL) {
    FreeSt = Fbd.UsbDeviceProtocol->FreeTransferBuffer (Fbd.gTxBuffer);
    Fbd.gTxBuffer = NULL;
    if (EFI_ERROR (FreeSt)) {
      DEBUG ((EFI_D_ERROR, "Fastboot USB: Unable to free Tx Buffer: %r\n", FreeSt));
      if (!EFI_ERROR (Status)) {
        Status = FreeSt;
      }
    }
  }
  if (Fbd.UsbDeviceProtocol != NULL && Fbd.gRxBuffer != NULL) {
    FreeSt = Fbd.UsbDeviceProtocol->FreeTransferBuffer (Fbd.gRxBuffer);
    Fbd.gRxBuffer = NULL;
    if (EFI_ERROR (FreeSt)) {
      DEBUG ((EFI_D_ERROR, "Fastboot USB: Unable to free Rx Buffer: %r\n", FreeSt));
      if (!EFI_ERROR (Status)) {
        Status = FreeSt;
      }
    }
  }

  if (DescSet.Descriptors != NULL) {
    FreePool (DescSet.Descriptors);
    DescSet.Descriptors = NULL;
  }
  if (DescSet.SSDescriptors != NULL) {
    FreePool (DescSet.SSDescriptors);
    DescSet.SSDescriptors = NULL;
  }
  return Status;
}

STATIC EFI_STATUS
ProcessBulkXfrCompleteRx (IN USB_DEVICE_TRANSFER_OUTCOME *Uto)
{
  EFI_STATUS Status = EFI_SUCCESS;

  switch (Uto->Status) {
  case UsbDeviceTransferStatusCompleteOK:
    if (FastbootCurrentState () == ExpectDataState)
      DataReady (Uto->BytesCompleted, FastbootDloadBuffer ());
    else if (Uto->BytesCompleted == 0)
      FastbootRequeueCmdRx ();
    else
      DataReady (Uto->BytesCompleted, Fbd.gRxBuffer);
    break;

  case UsbDeviceTransferStatusCancelled:
    DEBUG ((EFI_D_ERROR, "Bulk in XFR aborted\n"));
    Status = EFI_ABORTED;
    break;

  default:
    Status = EFI_DEVICE_ERROR;
    break;
  }
  return Status;
}

STATIC EFI_STATUS
ProcessBulkXfrCompleteTx (IN USB_DEVICE_TRANSFER_OUTCOME *Uto)
{
  EFI_STATUS Status = EFI_SUCCESS;

  switch (Uto->Status) {
  case UsbDeviceTransferStatusCompleteOK:
    DEBUG ((EFI_D_VERBOSE, "UsbDeviceTransferStatusCompleteOK\n"));
    if (FastbootCurrentState () == ExpectDataState)
      Status = Fbd.UsbDeviceProtocol->Send (ENDPOINT_IN, GetXfrSize (),
                                            FastbootDloadBuffer ());
    else
      Status = Fbd.UsbDeviceProtocol->Send (ENDPOINT_IN, GetXfrSize (),
                                            Fbd.gRxBuffer);
    break;

  case UsbDeviceTransferStatusCancelled:
    DEBUG ((EFI_D_ERROR, "Bulk in xfr aborted"));
    Status = EFI_ABORTED;
    break;

  default:
    DEBUG ((EFI_D_ERROR, "unhandled trasnfer status"));
    Status = EFI_DEVICE_ERROR;
    break;
  }
  return Status;
}

EFI_STATUS HandleUsbEvents (VOID)
{
  EFI_STATUS Status = EFI_SUCCESS;
  USB_DEVICE_EVENT Msg = UsbDeviceEventNoEvent;
  USB_DEVICE_EVENT_DATA Payload;
  UINTN PayloadSize = sizeof (Payload);

  ZeroMem (&Payload, sizeof (Payload));

  Status = Fbd.UsbDeviceProtocol->HandleEvent (&Msg, &PayloadSize, &Payload);
  if (EFI_ERROR (Status)) {
    DEBUG ((EFI_D_ERROR, "Fastboot USB: HandleEvent failed: %r\n", Status));
    return EFI_ABORTED;
  }
  if (UsbDeviceEventOemEvent == Msg) {
    if (Payload.OemData.Context != NULL) {
      FreePool (Payload.OemData.Context);
    }
    return EFI_SUCCESS;
  }
  if (UsbDeviceEventDeviceStateChange == Msg) {
    if (UsbDeviceStateConnected == Payload.DeviceState) {
      DEBUG ((EFI_D_VERBOSE, "Fastboot Device connected\n"));
      mUsbConnected = TRUE;
      Status = Fbd.UsbDeviceProtocol->Send (0x1, 511, Fbd.gRxBuffer);
    }
    if (UsbDeviceStateDisconnected == Payload.DeviceState) {
      DEBUG ((EFI_D_VERBOSE, "Fastboot Device disconnected\n"));
      mUsbConnected = FALSE;
    }
  } else if (UsbDeviceEventTransferNotification == Msg) {
    if (1 == USB_INDEX_TO_EP (Payload.TransferOutcome.EndpointIndex)) {
      if (USB_ENDPOINT_DIRECTION_OUT ==
          USB_INDEX_TO_EPDIR (Payload.TransferOutcome.EndpointIndex)) {
        Status = ProcessBulkXfrCompleteRx (&Payload.TransferOutcome);
        if (EFI_ERROR (Status)) {
          DEBUG ((EFI_D_ERROR,
                  "Error, should not happen! Check your USB connection"));
        }
      } else {
        Status = ProcessBulkXfrCompleteTx (&Payload.TransferOutcome);
        if (EFI_ERROR (Status)) {
          DEBUG ((EFI_D_ERROR,
                  "Error, should not happen! Check your USB connection"));
        }
      }
    }
  }
  return Status;
}

/* Minimal on-device fastboot screen: "FASTBOOTMODE" + single "Exit" option. */

#ifndef SCAN_PAGE_UP
#define SCAN_PAGE_UP      0x0009
#endif
#ifndef SCAN_PAGE_DOWN
#define SCAN_PAGE_DOWN    0x000A
#endif
#ifndef SCAN_SUSPEND
#define SCAN_SUSPEND      0x0102
#endif
#define FB_SCAN_VOL_UP    0x0104
#define FB_SCAN_VOL_DOWN  0x0105

#define FB_ATTR_NORMAL    EFI_TEXT_ATTR (EFI_LIGHTGRAY, EFI_BLACK)
#define FB_ATTR_SELECTED  EFI_TEXT_ATTR (EFI_BLACK, EFI_LIGHTGRAY)
#define FB_ATTR_TITLE     EFI_TEXT_ATTR (EFI_WHITE, EFI_BLACK)

STATIC EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *mFbInputEx = NULL;
STATIC BOOLEAN                            mFbInputExChecked = FALSE;
STATIC BOOLEAN                            mFbExitRequested = FALSE;

VOID
FastbootRequestExitToMenu (VOID)
{
  mFbExitRequested = TRUE;
}

STATIC
EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *
FastbootGetInputEx (VOID)
{
  EFI_STATUS  Status;

  if (mFbInputExChecked) {
    return mFbInputEx;
  }
  mFbInputExChecked = TRUE;
  if (gST == NULL || gST->ConsoleInHandle == NULL) {
    return NULL;
  }
  Status = gBS->HandleProtocol (gST->ConsoleInHandle,
                                &gEfiSimpleTextInputExProtocolGuid,
                                (VOID **)&mFbInputEx);
  if (EFI_ERROR (Status)) {
    mFbInputEx = NULL;
  }
  return mFbInputEx;
}

STATIC
BOOLEAN
FastbootReadRawKey (OUT EFI_INPUT_KEY *OutKey)
{
  EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL  *InputEx;
  EFI_KEY_DATA                        KeyData;
  EFI_INPUT_KEY                       Key;
  EFI_STATUS                          Status;

  OutKey->ScanCode    = SCAN_NULL;
  OutKey->UnicodeChar = CHAR_NULL;

  InputEx = FastbootGetInputEx ();
  if (InputEx != NULL) {
    KeyData.Key.ScanCode    = SCAN_NULL;
    KeyData.Key.UnicodeChar = CHAR_NULL;
    Status = InputEx->ReadKeyStrokeEx (InputEx, &KeyData);
    if (!EFI_ERROR (Status) &&
        (KeyData.Key.ScanCode != SCAN_NULL || KeyData.Key.UnicodeChar != CHAR_NULL)) {
      *OutKey = KeyData.Key;
      return TRUE;
    }
  }

  if (gST != NULL && gST->ConIn != NULL) {
    Key.ScanCode    = SCAN_NULL;
    Key.UnicodeChar = CHAR_NULL;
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
FastbootDrainKeys (IN UINT32 SettleMs)
{
  EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL  *InputEx = FastbootGetInputEx ();
  EFI_INPUT_KEY                       Dummy;
  UINT32                              Elapsed = 0;
  UINT32                              QuietMs = 0;
  UINT32                              MaxMs   = SettleMs + 250;

  while (Elapsed < MaxMs) {
    BOOLEAN  SawKey = FALSE;
    UINTN    Burst  = 0;

    while (Burst < 16 && FastbootReadRawKey (&Dummy)) {
      SawKey = TRUE;
      Burst++;
    }
    if (SawKey) {
      QuietMs = 0;
    } else {
      QuietMs += 20;
    }
    if (Elapsed >= SettleMs && QuietMs >= 80) {
      break;
    }
    gBS->Stall (20 * 1000);
    Elapsed += 20;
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
FastbootDrawModeScreen (VOID)
{
  gST->ConOut->SetAttribute (gST->ConOut, FB_ATTR_TITLE);
  gST->ConOut->ClearScreen (gST->ConOut);
  gST->ConOut->EnableCursor (gST->ConOut, FALSE);

  Print (L"FASTBOOTMODE\r\n\r\n");

  gST->ConOut->SetAttribute (gST->ConOut, FB_ATTR_SELECTED);
  Print (L" > Exit \r\n");

  gST->ConOut->SetAttribute (gST->ConOut, FB_ATTR_NORMAL);
}

STATIC
BOOLEAN
FastbootPollExitKey (VOID)
{
  EFI_INPUT_KEY  Key;

  if (!FastbootReadRawKey (&Key)) {
    return FALSE;
  }

  /* Ignore Volume Up/Down so releasing or bumping volume never exits. */
  if (Key.ScanCode == SCAN_UP ||
      Key.ScanCode == SCAN_PAGE_UP ||
      Key.ScanCode == FB_SCAN_VOL_UP ||
      Key.ScanCode == SCAN_DOWN ||
      Key.ScanCode == SCAN_PAGE_DOWN ||
      Key.ScanCode == FB_SCAN_VOL_DOWN) {
    return FALSE;
  }

  if (Key.ScanCode == SCAN_SUSPEND ||
      Key.UnicodeChar == CHAR_CARRIAGE_RETURN ||
      Key.UnicodeChar == CHAR_LINEFEED ||
      Key.UnicodeChar == L' ') {
    return TRUE;
  }

  return FALSE;
}

VOID
FastbootRequeueCmdRx (VOID)
{
  if (mUsbConnected && !mFbExitRequested &&
      Fbd.UsbDeviceProtocol != NULL && Fbd.gRxBuffer != NULL) {
    (VOID)Fbd.UsbDeviceProtocol->Send (ENDPOINT_IN, GetXfrSize (), Fbd.gRxBuffer);
  }
}

STATIC VOID
FastbootAbortTxAndDrain (IN UINT32 DrainMs)
{
  UINT64 StartMs;

  if (Fbd.UsbDeviceProtocol == NULL) {
    return;
  }
  if (Fbd.UsbDeviceProtocol->AbortXfer != NULL) {
    (VOID)Fbd.UsbDeviceProtocol->AbortXfer (ENDPOINT_OUT);
  }
  StartMs = GetTimerCountms ();
  while ((GetTimerCountms () - StartMs) < DrainMs) {
    USB_DEVICE_EVENT Msg = UsbDeviceEventNoEvent;
    USB_DEVICE_EVENT_DATA Payload;
    UINTN PayloadSize = sizeof (Payload);

    ZeroMem (&Payload, sizeof (Payload));
    if (EFI_ERROR (Fbd.UsbDeviceProtocol->HandleEvent (&Msg, &PayloadSize, &Payload))) {
      break;
    }
    if (Msg == UsbDeviceEventOemEvent) {
      if (Payload.OemData.Context != NULL) {
        FreePool (Payload.OemData.Context);
      }
      continue;
    }
    if (Msg == UsbDeviceEventDeviceStateChange) {
      mUsbConnected = (Payload.DeviceState == UsbDeviceStateConnected);
      break;
    }
    if (Msg == UsbDeviceEventTransferNotification &&
        1 == USB_INDEX_TO_EP (Payload.TransferOutcome.EndpointIndex) &&
        USB_ENDPOINT_DIRECTION_IN ==
            USB_INDEX_TO_EPDIR (Payload.TransferOutcome.EndpointIndex) &&
        Payload.TransferOutcome.Status != UsbDeviceTransferStatusActive) {
      break;
    }
    if (Msg == UsbDeviceEventNoEvent) {
      gBS->Stall (1000);
    }
  }
}

EFI_STATUS
FastbootWaitForTxComplete (IN UINT32 TimeoutMs)
{
  UINT64 StartMs;

  if (Fbd.UsbDeviceProtocol == NULL) {
    return EFI_NOT_STARTED;
  }

  StartMs = GetTimerCountms ();
  while ((GetTimerCountms () - StartMs) < TimeoutMs) {
    USB_DEVICE_EVENT Msg = UsbDeviceEventNoEvent;
    USB_DEVICE_EVENT_DATA Payload;
    UINTN PayloadSize = sizeof (Payload);
    EFI_STATUS Status;

    ZeroMem (&Payload, sizeof (Payload));
    Status = Fbd.UsbDeviceProtocol->HandleEvent (&Msg, &PayloadSize, &Payload);
    if (EFI_ERROR (Status)) {
      FastbootAbortTxAndDrain (50);
      return Status;
    }
    if (Msg == UsbDeviceEventOemEvent) {
      if (Payload.OemData.Context != NULL) {
        FreePool (Payload.OemData.Context);
      }
      continue;
    }
    if (Msg == UsbDeviceEventDeviceStateChange) {
      if (Payload.DeviceState == UsbDeviceStateDisconnected) {
        mUsbConnected = FALSE;
        FastbootAbortTxAndDrain (50);
        return EFI_NO_MEDIA;
      }
      if (Payload.DeviceState == UsbDeviceStateConnected) {
        mUsbConnected = TRUE;
        FastbootAbortTxAndDrain (50);
        return EFI_ABORTED;
      }
    } else if (Msg == UsbDeviceEventTransferNotification &&
               1 == USB_INDEX_TO_EP (Payload.TransferOutcome.EndpointIndex) &&
               USB_ENDPOINT_DIRECTION_IN ==
                   USB_INDEX_TO_EPDIR (Payload.TransferOutcome.EndpointIndex)) {
      if (Payload.TransferOutcome.Status == UsbDeviceTransferStatusCompleteOK) {
        return EFI_SUCCESS;
      }
      if (Payload.TransferOutcome.Status != UsbDeviceTransferStatusActive) {
        return EFI_ABORTED;
      }
    } else {
      if (FastbootPollExitKey ()) {
        mFbExitRequested = TRUE;
        FastbootAbortTxAndDrain (50);
        return EFI_ABORTED;
      }
      gBS->Stall (1000);
    }
  }

  DEBUG ((EFI_D_WARN, "Fastboot USB: TX wait timed out after %u ms, aborting EP 0x81\n",
          TimeoutMs));
  FastbootAbortTxAndDrain (150);
  return EFI_TIMEOUT;
}

EFI_STATUS FastbootInitialize (VOID)
{
  EFI_STATUS Status = EFI_SUCCESS;

  mFbExitRequested = FALSE;

  Status = FastbootUsbDeviceStart ();
  if (Status != EFI_SUCCESS) {
    DEBUG ((EFI_D_ERROR, "couldnt Start fastboot usb device, exiting"));
    return Status;
  }
  StoreRootDeviceType ();

  FastbootDrainKeys (250);
  FastbootDrawModeScreen ();

  while (1) {
    Status = HandleUsbEvents ();
    if (EFI_ERROR (Status) && (Status != EFI_ABORTED)) {
      DEBUG ((EFI_D_ERROR, "Error, failed to handle USB event\n"));
      break;
    }

    if (mFbExitRequested || FastbootPollExitKey ()) {
      mFbExitRequested = FALSE;
      break;
    }

    if (FastbootFatal ()) {
      DEBUG ((EFI_D_ERROR, "Continue detected, Exiting App...\n"));
      break;
    }
  }

  FastbootDrainKeys (200);

  Status = FastbootCmdsUnInit ();
  if (Status != EFI_SUCCESS) {
    DEBUG ((EFI_D_ERROR, "couldnt uninit fastboot\n"));
    return Status;
  }

  Status = FastbootUsbDeviceStop ();
  return Status;
}
