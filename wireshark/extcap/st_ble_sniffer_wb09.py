#!/usr/bin/env python3

# Copyright 2014 Roland Knall <rknall [AT] gmail.com>
#
# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
#

# ******************************************************************************
# *
# *          Portions COPYRIGHT 2025 STMicroelectronics
# *
# * @file    st_ble_sniffer_wb09.py
# * @author  MDRF GPAM Group
# * @brief   Interface between the STM32WB0 BLE Sniffer protocol and wireshark
# ******************************************************************************

from __future__ import print_function

import sys
import re
import argparse
import time
import struct
import array
import serial
from threading import Thread
import serial.tools.list_ports
import libscrc

# Global constants 

EXTCAP_VERSION = "1.0.1a"

ERROR_USAGE     = 0
ERROR_ARG       = 1
ERROR_INTERFACE = 2
ERROR_FIFO      = 3
ERROR_DELAY     = 4

CTRL_CMD_INITIALIZED = 0
CTRL_CMD_SET         = 1
CTRL_CMD_ADD         = 2
CTRL_CMD_REMOVE      = 3
CTRL_CMD_ENABLE      = 4
CTRL_CMD_DISABLE     = 5
CTRL_CMD_STATUSBAR   = 6
CTRL_CMD_INFORMATION = 7
CTRL_CMD_WARNING     = 8
CTRL_CMD_ERROR       = 9

CTRL_ARG_NONE           = 0
CTRL_ARG_PRI_PHY        = 1
# CTRL_ARG_ADDR_FILTER_ON = 2
CTRL_ARG_RSSI_THR       = 3
CTRL_ARG_PRI_CH         = 4
CTRL_ARG_LTK            = 5
CTRL_ARG_LOGGER         = 6
CTRL_ARG_ADD_TARGET     = 7
# CTRL_ARG_DEL_TARGET     = 8
CTRL_ARG_RESET          = 9

ST_SNIFFER_REPORT_EVENT_TYPE     = 0x0012
ST_SNIFFER_REPORT_EVENT_HDR_SIZE = 16

ST_SNIFFER_DISABLE = 0
ST_SNIFFER_ENABLE  = 1
ST_SNIFFER_RESET   = 2

FLAGS_DEF = 0x1F

PRI_PHY_RANGE     = [0, 1, 2]
PRI_PHY_DEF       = 0
PRI_PHY_SHORT_MSG = "PHY used on primary channels"
PRI_PHY_LONG_MSG  = PRI_PHY_SHORT_MSG + "> LE 1M only (0), LE Coded only (1), or alternate use LE 1M and LE Coded (2)"

ADDR_FILTER_ON_RANGE     = [0, 1]
ADDR_FILTER_ON_DEF       = 0
ADDR_FILTER_ON_SHORT_MSG = "Address filtering"
ADDR_FILTER_ON_LONG_MSG  = ADDR_FILTER_ON_SHORT_MSG + "> Disabled (0) or enabled (1)"

RSSI_THR_RANGE     = list(range(-127, 21))
RSSI_THR_RANGE    += [127]
RSSI_THR_DEF       = 127
RSSI_THR_SHORT_MSG = "RSSI-based filtering"
RSSI_THR_LONG_MSG  = RSSI_THR_SHORT_MSG + "> Disabled (127) or enabled with RSSI threshold in [-127, 20]"

PRI_CH_RANGE     = [37, 38, 39]
PRI_CH_DEF       = 37
PRI_CH_SHORT_MSG = "Primary channel index"
PRI_CH_LONG_MSG  = PRI_CH_SHORT_MSG + "> Fixed in [37, 39] or randomly selected (0)" 

LTK_DEF       = "0" * 32
LTK_SHORT_MSG = "Long Term Key"
LTK_LONG_MSG  = LTK_SHORT_MSG + "> Sequence of 16 octets (LSO on the right). Passkey shall be zero-padded on MSOs."

NO_ADDR = "0:00:00:00:00:00:00"

READ_FROM_SERIAL_NO_PACKET   = 0
READ_FROM_SERIAL_GOOD_PACKET = 1
READ_FROM_SERIAL_BAD_PACKET  = 2

TIME_TO_STOP_READ_FROM_SERIAL    = 1 # seconds

# Global variables 

initialized  = False
ser          = serial.Serial(baudrate=921600, timeout=TIME_TO_STOP_READ_FROM_SERIAL)

flags          = FLAGS_DEF
pri_phy        = PRI_PHY_DEF
addr_filter_on = ADDR_FILTER_ON_DEF
rssi_thr       = RSSI_THR_DEF
pri_ch         = PRI_CH_DEF
ltk            = LTK_DEF

sniffer_enable_success    = bytearray([0x04,0x0E,0x04,0x01,0x63,0xFC,0x00]) # HCI cmd indicator: 0x04, Event code: HCI command complete (0x0E),
                                                                            # Tot par length: 4, Num HCI_Command Packets: 1, Opcode: ACI HAL Enable Sniffing (0xFC63)
                                                                            # Return status: 0
sniffer_configure_success = bytearray([0x04,0x0E,0x04,0x01,0x62,0xFC,0x00]) # HCI cmd indicator: 0x04, Event code: HCI command complete (0x0E),
                                                                            # Tot par length: 4, Num HCI_Command Packets: 1, Opcode: ACI HAL Configure Sniffing (0xFC62)
                                                                            # Return status: 0

# Class definitions

"""
This code has been taken from http://stackoverflow.com/questions/5943249/python-argparse-and-controlling-overriding-the-exit-status-code - originally developed by Rob Cowie http://stackoverflow.com/users/46690/rob-cowie
"""
class ArgumentParser(argparse.ArgumentParser):
    def _get_action_from_name(self, name):
        """Given a name, get the Action instance registered with this parser.
        If only it were made available in the ArgumentError object. It is
        passed as it's first arg...
        """
        container = self._actions
        if name is None:
            return None
        for action in container:
            if '/'.join(action.option_strings) == name:
                return action
            elif action.metavar == name:
                return action
            elif action.dest == name:
                return action

    def error(self, message):
        exc = sys.exc_info()[1]
        if exc:
            exc.argument = self._get_action_from_name(exc.argument_name)
            raise exc
        super(ArgumentParser, self).error(message)

# Functions definitions 

#### EXTCAP FUNCTIONALITY SECTION

def extcap_config(interface, option):
    """
    @brief  This method prints the STM32WB09 specific extcap configuration,
            which will be picked up by the interface in Wireshark
            to present a interface specific configuration for this extcap plugin
    """
    args = []
    
    args.append((CTRL_ARG_PRI_PHY, '--pri_phy', PRI_PHY_SHORT_MSG, PRI_PHY_LONG_MSG, 'integer', '{default=%d}' %PRI_PHY_DEF))
    # args.append((CTRL_ARG_ADDR_FILTER_ON, '--addr_filter_on', ADDR_FILTER_ON_SHORT_MSG, ADDR_FILTER_ON_LONG_MSG, 'integer', '{default=%d}' %ADDR_FILTER_ON_DEF))
    args.append((CTRL_ARG_RSSI_THR, '--rssi_thr', RSSI_THR_SHORT_MSG, RSSI_THR_LONG_MSG, 'integer', '{default=%d}' %RSSI_THR_DEF))
    args.append((CTRL_ARG_PRI_CH, '--pri_ch', PRI_CH_SHORT_MSG, PRI_CH_LONG_MSG, 'integer', '{default=%d}' %PRI_CH_DEF))
    args.append((CTRL_ARG_LTK, '--ltk', LTK_SHORT_MSG, LTK_LONG_MSG, 'string', '{default=%s}' %LTK_DEF))
    
    if len(option) <= 0:
        for arg in args:
            print("arg {number=%d}{call=%s}{display=%s}{tooltip=%s}{type=%s}%s" %arg)

def extcap_version():
    """!
    @brief  Print the external capture version
    """
    print("extcap {version=" + EXTCAP_VERSION + "}{help=https://www.wireshark.org}{display=STM32WB09 interface}")

def extcap_interfaces():
    """!
    @brief  Print the external capture interface
    """
    extcap_version()
    
    find_sniffers()
    
    print("control {number=%d}{type=selector}{display=%s}{tooltip=%s}{default=%d}" %(CTRL_ARG_PRI_PHY, PRI_PHY_SHORT_MSG, PRI_PHY_LONG_MSG, PRI_PHY_DEF))
    # print("control {number=%d}{type=selector}{display=%s}{tooltip=%s}{default=%d}" %(CTRL_ARG_ADDR_FILTER_ON, ADDR_FILTER_ON_SHORT_MSG, ADDR_FILTER_ON_LONG_MSG, ADDR_FILTER_ON_DEF))
    print("control {number=%d}{type=string}{display=Target BD address}{tooltip=Target BD address to follow}{default=%s}"
          "{validation=^[0-1]{1}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}$}" %(CTRL_ARG_ADD_TARGET, NO_ADDR))
    # print("control {number=%d}{type=string}{display=Remove target BD address}{tooltip=Target BD address followed}{default=%s}"
          # "{validation=^[0-1]{1}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}:[a-fA-F0-9]{2}$}" %(CTRL_ARG_DEL_TARGET, NO_ADDR))
    print("control {number=%d}{type=selector}{display=%s}{tooltip=%s}{default=%d}" %(CTRL_ARG_RSSI_THR, RSSI_THR_SHORT_MSG, RSSI_THR_LONG_MSG, RSSI_THR_DEF))
    print("control {number=%d}{type=selector}{display=%s}{tooltip=%s}{default=%d}" %(CTRL_ARG_PRI_CH, PRI_CH_SHORT_MSG, PRI_CH_LONG_MSG, PRI_CH_DEF))
    print("control {number=%d}{type=string}{display=%s}{tooltip=%s}{default=%s}"
          "{validation=^[a-fA-F0-9]{32}$}" %(CTRL_ARG_LTK, LTK_SHORT_MSG, LTK_LONG_MSG, LTK_DEF))
    print("control {number=%d}{type=button}{role=logger}{display=Log}{tooltip=Log per interface}" %CTRL_ARG_LOGGER)
    print("control {number=%d}{type=button}{display=Reset}{tooltip=Reset the sniffer configuration}" %CTRL_ARG_RESET)

def extcap_dlts(interface):
    print("dlt {number=147}{name=ST_BLE_sniffer}{display=ST BLE Sniffer DLTS}")

#### UTILS SECTION

def log(message):
    """!
    @brief  Add message to logs 
    
    @param  message String to log
    """
    global fn_out
    control_write(fn_out, CTRL_ARG_LOGGER, CTRL_CMD_ADD, message)

def logln(message):
    """!
    @brief  Add message to logs with an new line end
    
    @param  message String to log
    """
    log(message+"\n")

def unsigned(n):
    """!
    @brief  Convert a number to an unsinged 32 bits integer 
    
    @param  n       A number
    """
    return int(n) & 0xFFFFFFFF

def send_sniff_enable(enable):
    """!
    @brief  Send HCI vendor specific sniffer set enable command
    
    @param  enable  Start (enable = 1) and stop (enable = 0) sniffing
    """
    
    assert enable in range(2), "'enable' must be in [0, 1]"
    
    test_cmd = bytearray([0x01, 0x63, 0xFC, 0x01, enable]) # HCI cmd indicator: 0x01, Opcode: 0xfc63, Tot par length: 1
    ser.write(test_cmd)
    
def send_sniff_configure(flags=0x1F, pri_phy=PRI_PHY_DEF, addr_filter_on=ADDR_FILTER_ON_DEF, rssi_thr=RSSI_THR_DEF, pri_ch=PRI_CH_DEF, ltk=bytearray.fromhex(LTK_DEF)):
    """!
    @brief  Send HCI vendor specific sniffer set configuration parameters command
    
    @param  flags          Indicates the command parameters that are applied:
                           - Bit 0: pri_phy applied
                           - Bit 1: addr_filter_on applied
                           - Bit 2: rssi_thr applied
                           - Bit 3: pri_ch applied
                           - Bit 4: ltk applied
                           - Bit 5-7: RFU
    @param  pri_phy        Sniff on a selected primary PHY
                           (LE 1M: pri_phy = 0, LE Coded: pri_phy = 1)
                           or alternate the use of LE 1M and LE Coded PHYs
                           (pri_phy = 2)
    @param  addr_filter_on Use (addr_filter_on = 1) or don't use (addr_filter_on = 0)
                           the Filter Accept List
    @param  rssi_thr       Filter (rssi_thr in [-127,20]) or don't filter
                           (rssi_thr = 127) based on RSSI
    @param  pri_ch         Sniff on a selected primary channel (pri_ch in [37,39])
    @param  ltk            Key used to decrypt a connection.
                           It can be any of:
                           - a Long Term Key
                           - a 6-digits numeric code used for the Passkey Entry
                             method of pairing
                           - a key used for the Out of Band method of pairing
    """
    
    assert flags != 0 and (flags & 0xE0) == 0, "flags: must have at least 1 non-RFU bit set and all RFU bits cleared"
    assert pri_phy in PRI_PHY_RANGE, "pri_phy: " + PRI_PHY_LONG_MSG
    assert addr_filter_on in ADDR_FILTER_ON_RANGE, "addr_filter_on: " + ADDR_FILTER_ON_LONG_MSG
    assert rssi_thr in RSSI_THR_RANGE, "rssi_thr: " + RSSI_THR_LONG_MSG
    assert pri_ch in PRI_CH_RANGE, "pri_ch: " + PRI_CH_LONG_MSG
    assert len(ltk) == 16, "ltk: " + LTK_LONG_MSG
    
    test_cmd = bytearray([0x01, 0x62, 0xFC, 0x15, flags, pri_phy, addr_filter_on]) + \
               rssi_thr.to_bytes(1, 'big', signed = True) + pri_ch.to_bytes(1, 'big') + ltk # HCI cmd indicator: 0x01, Opcode: 0xfc62, Tot par length: 21
    ser.write(test_cmd)

def send_sniff_add_target(type, target):
    """!
    @brief  Send HCI standard command to add a target to the Filter Accept List
    
    @param  type   Target is a public address (0) or a random address (1)
    @param  target 6 bytes BD Address
    """
    
    assert type in [0, 1], "'type' must be public (0) or random (1)"
    assert len(target) == 6, "'target' must be a sequence of 6 octets"
    
    target.reverse() # little endian
    test_cmd = bytearray([0x01, 0x11, 0x20, 0x07, type]) + target # HCI cmd indicator: 0x01, Opcode: 0x2011, Tot par length: 7
    ser.write(test_cmd)

def send_sniff_del_target(type, target):
    """!
    @brief  Send HCI standard command to delete a target from the Filter Accept List
    
    @param  type   Target is a public address (0) or a random address (1)
    @param  target 6 bytes BD Address
    """
    
    assert type in [0, 1], "'type' must be public (0) or random (1)"
    assert len(target) == 6, "'target' must be a sequence of 6 octets"
    
    target.reverse() # little endian
    test_cmd = bytearray([0x01, 0x12, 0x20, 0x07, type]) + target # HCI cmd indicator: 0x01, Opcode: 0x2012, Tot par length: 7
    ser.write(test_cmd)

def send_sniff_del_all_targets():
    """!
    @brief  Send HCI standard command to delete all targets from the Filter Accept List
    """
    test_cmd = bytearray([0x01, 0x10, 0x20, 0x00]) # HCI cmd indicator: 0x01, Opcode: 0x2010, Tot par length: 0
    ser.write(test_cmd)

def log_bytearray(pckt):
    """!
    @brief  Print a bytearray in the logs
    """
    s=("[")
    for b in pckt:
        s+=("0x%0.2X "%b)
    s+=("]")
    logln(s)

def equal(a,b):
    """!
    @brief  Check strict equality of two byte arrays
    """
    if(len(a) != len(b)):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True

def find_sniffers():
    """!
    @brief  Discover the STM32WB09 Sniffers on com ports 
    """
    ports = serial.tools.list_ports.comports()
    for device in sorted(ports):
        # print("name %s" %device.name)
        # if device.vid != None:
            # print("-- vid %d" %device.vid)
        # if device.pid != None:
            # print("-- pid %d" %device.pid)
        # if device.vid == 3368 and device.pid == 516: # BlueNRG-LPx
        if device.vid == 1155 and device.pid == 14159: # STM32WB09
            try:
                ser.port = device.name
                ser.open()
                
                found = False
                trial = 0
                # Check if the sniffer enable command responds correctly to detect if the device is a ST BLE sniffer
                # Give the device multiple chances to answer to increase detection reliability
                while (trial < 5 and not found):
                    rcv = bytearray()
                    send_sniff_enable(ST_SNIFFER_DISABLE)
                    for _ in range(len(sniffer_enable_success)):
                        rcv += ser.read()
                    if equal(rcv, sniffer_enable_success):
                        print("interface {value=%s}{display=STM32WB09 sniffer interface on %s}"%(device.name, device.name))
                        found = True
                    trial += 1
                
                ser.close()
            except:
                e = sys.exc_info()[0]
    
#### PCAP SECTION

def pcap_header():
    """!
    @brief  Create a suitable PCAP header for the sniffer capture (Global Header)
    """
    header = bytearray()
    header += struct.pack('<L', int('a1b2c3d4', 16)) # Magic number
    header += struct.pack('<H', unsigned(2))  # Pcap Major Version
    header += struct.pack('<H', unsigned(4))  # Pcap Minor Version
    header += struct.pack('<I', int(0))  # Timezone
    header += struct.pack('<I', int(0))  # Accuracy of timestamps
    header += struct.pack('<L', int('00000fff', 16))  # Max Length of capture frame
    header += struct.pack('<L', unsigned(148))  # DLT USER1 , own protocol

    return header

def pcap_from_serial():
    """!
    @brief  Read next packet from serial port

    @note   Basically here we are parsing HCI vendor specific events.
            That data payload field is then encapsulated in pcap format with the frame header
            and sniffer header
    """
    pcap = bytearray()
    
    timestamp = time.time()
    timestamp_floor = int(timestamp)
    timestamp_offset_us = int((timestamp - timestamp_floor) * 1000000)
    
    Timestamp      = bytearray()
    RSSI           = None
    PHY            = None
    Channel        = None
    Access_Address = bytearray()
    CRC_Init       = bytearray()
    Flags          = None
    Event_Counter  = bytearray()
    Event_Type     = None
    PDU_Class      = None
    PDU_Length     = bytearray()
    PDU            = bytearray()
    pdu_reported   = False
    
    # wait for event frame start (1st byte)
    b = None
    while not b in [b'\x82', b'']:
        b = ser.read()
    if b == b'':
        return None, READ_FROM_SERIAL_NO_PACKET
    # verify it's a vendor specific event (2nd byte)
    b = ser.read()
    if b == b'\xFF':
        # get the parameter total length (3rd and 4th bytes)
        length = bytearray()
        for i in range(2):
            b = ser.read()
            length += b
        length = int.from_bytes(length, 'little')
        # get the payload's parameters
        event_type = bytearray()
        for i in range(length):
            b = ser.read()
            # get the subevent code and check whether it is the expected one
            if i < 2:
                event_type += b
                if (i == 1):
                    event_type = int.from_bytes(event_type, 'little')
                    if event_type != ST_SNIFFER_REPORT_EVENT_TYPE:
                        logln("Unknown event received")
            # keep on parsing the event if it is the expected one
            if event_type == ST_SNIFFER_REPORT_EVENT_TYPE:
                if i in range(2, 6):
                    Timestamp += b
                    if i == 5:
                        Timestamp = int.from_bytes(Timestamp, 'little')
                elif i == 6:
                    RSSI = int.from_bytes(b, 'little', signed = True)
                elif i == 7:
                    PHY = int.from_bytes(b, 'little')
                elif i == 8:
                    Channel = int.from_bytes(b, 'little')
                elif i in range(9, 13):
                    Access_Address += b
                    if i == 12:
                        Access_Address = int.from_bytes(Access_Address, 'little')
                elif i in range(13, 16):
                    CRC_Init += b
                    if i == 15:
                        CRC_Init = int.from_bytes(CRC_Init, 'little')
                elif i == 16:
                    Flags = int.from_bytes(b, 'little')
                elif i in range(17, 19):
                    Event_Counter += b
                    if i == 18:
                        Event_Counter = int.from_bytes(Event_Counter, 'little')
                elif i == 19:
                    Event_Type = int.from_bytes(b, 'little')
                elif i == 20:
                    PDU_Class = int.from_bytes(b, 'little')
                elif i in range(21, 23):
                    PDU_Length += b
                    if i == 22:
                        PDU_Length = int.from_bytes(PDU_Length, 'little')
                        pdu_reported = (PDU_Length == (length - 23))
                elif (i >= 23) and pdu_reported:
                    PDU += b
        
        if (event_type == ST_SNIFFER_REPORT_EVENT_TYPE) and pdu_reported:
            crc24 = libscrc.hacker24(data = PDU, poly = 0x00065B, init = CRC_Init, xorout = 0x00000000, refin = True, refout = True, reinit = True)
            for i in range(3):
                PDU += struct.pack('<B', (crc24 >> (8 * i)) & 0xFF)
            PDU_Length += 3
            # Packet Header
            pcap += struct.pack('<L', unsigned(timestamp_floor))
            pcap += struct.pack('<L', unsigned(timestamp_offset_us))
            pcap += struct.pack('<L', unsigned(ST_SNIFFER_REPORT_EVENT_HDR_SIZE + PDU_Length))
            pcap += struct.pack('<L', unsigned(ST_SNIFFER_REPORT_EVENT_HDR_SIZE + PDU_Length))
            # Packet Data
            pcap += struct.pack('<B', int(ser.port[3:5])) # (size:1) Board ID => COM port number (replaces PDU_Class in size)
            pcap += struct.pack('>L', unsigned(Timestamp)) # (size:4)
            pcap += struct.pack('<b', RSSI) # (size:1)
            pcap += struct.pack('<B', PHY) # (size:1)
            pcap += struct.pack('<B', Channel) # (size:1)
            pcap += struct.pack('<B', Flags) # (size:1)
            pcap += struct.pack('<H', unsigned(Event_Counter)) # (size:2)
            pcap += struct.pack('<B', Event_Type) # (size:1)
            # pcap += struct.pack('<B', PDU_Class) # (size:1)
            pcap += struct.pack('<L', unsigned(Access_Address)) # (size:4)
            for b in PDU:
                pcap += struct.pack('<B', b)
            
            return pcap, READ_FROM_SERIAL_GOOD_PACKET
    
    return None, READ_FROM_SERIAL_BAD_PACKET

#### CONTROLS SECTION

def control_read(fn):
    """!
    @brief  Read from Wireshark control in fifo 

    @param  fn  Fifo to read from
    """
    try:
        header = fn.read(6)
        sp, _, length, arg, typ = struct.unpack('>sBHBB', header)
        if length > 2:
            payload = fn.read(length - 2).decode('utf-8', 'replace')
        else:
            payload = ''
        return arg, typ, payload
    except Exception:
        return None, None, None

def control_read_thread(control_in, fn_out):
    """!
    @brief  Handle STM32WB09 specific incoming control commands
    
    @param  control_in  Fifo to read from
    @param  fn_out      Fifo to write controls
    """
    global initialized, flags, pri_phy, addr_filter_on, rssi_thr, pri_ch, ltk
    
    with open(control_in, 'rb', 0) as fn:
        arg = CTRL_ARG_NONE
        while arg is not None:
            arg, typ, payload = control_read(fn)
            if typ == CTRL_CMD_INITIALIZED:
                initialized = True
            if initialized and ser.is_open:
                if arg == CTRL_ARG_PRI_PHY:
                    flags = 0x01
                    pri_phy = int(payload)
                    send_sniff_configure(flags=flags, pri_phy=pri_phy)
                    logln(PRI_PHY_SHORT_MSG + " set to : " + payload)
                # elif arg == CTRL_ARG_ADDR_FILTER_ON:
                    # flags = 0x02
                    # addr_filter_on = int(payload)
                    # send_sniff_configure(flags=flags, addr_filter_on=addr_filter_on)
                    # logln(ADDR_FILTER_ON_SHORT_MSG + " set to : " + payload)
                elif arg == CTRL_ARG_RSSI_THR:
                    flags = 0x04
                    rssi_thr = int(payload)
                    send_sniff_configure(flags=flags, rssi_thr=rssi_thr)
                    logln(RSSI_THR_SHORT_MSG + " set to : " + payload)
                elif arg == CTRL_ARG_PRI_CH:
                    flags = 0x08
                    pri_ch = int(payload)
                    send_sniff_configure(flags=flags, pri_ch=pri_ch)
                    logln(PRI_CH_SHORT_MSG + " set to : " + payload)
                elif arg == CTRL_ARG_LTK:
                    flags = 0x10
                    ltk = payload
                    ltk_ba = bytearray.fromhex(ltk) # big endian
                    ltk_ba.reverse() # little endian
                    send_sniff_configure(flags=flags, ltk=ltk_ba)
                    logln(LTK_SHORT_MSG + " set to : 0x%s" % payload)
                elif arg == CTRL_ARG_ADD_TARGET:
                    send_sniff_del_all_targets()
                    if payload == NO_ADDR:
                        send_sniff_configure(flags=0x02, addr_filter_on=0)
                        logln("Target reset")
                    else:
                        values = payload
                        values = values.split(':')
                        addr_type = int(values[0])
                        address = bytearray()
                        for value in values[1:]:
                            address += int(value, 16).to_bytes(1, 'big')
                        send_sniff_add_target(addr_type, address)
                        send_sniff_configure(flags=0x02, addr_filter_on=1)
                        logln("Target set to : " + payload)
                # elif arg == CTRL_ARG_DEL_TARGET:
                    # values = payload
                    # values = values.split(':')
                    # addr_type = int(values[0])
                    # address = bytearray()
                    # for value in values[1:]:
                        # address += int(value, 16).to_bytes(1, 'big')
                    # send_sniff_del_target(addr_type, address)
                    # logln("Deleted target set to : " + payload)
                elif arg == CTRL_ARG_RESET:
                    send_sniff_configure()
                    send_sniff_del_all_targets()
                    flags          = FLAGS_DEF
                    pri_phy        = PRI_PHY_DEF
                    addr_filter_on = ADDR_FILTER_ON_DEF
                    rssi_thr       = RSSI_THR_DEF
                    pri_ch         = PRI_CH_DEF
                    ltk            = LTK_DEF
                    control_write(fn_out, CTRL_ARG_PRI_PHY, CTRL_CMD_REMOVE)
                    # control_write(fn_out, CTRL_ARG_ADDR_FILTER_ON, CTRL_CMD_REMOVE)
                    control_write(fn_out, CTRL_ARG_RSSI_THR, CTRL_CMD_REMOVE)
                    control_write(fn_out, CTRL_ARG_PRI_CH, CTRL_CMD_REMOVE)
                    control_write(fn_out, CTRL_ARG_LTK, CTRL_CMD_REMOVE)
                    control_write(fn_out, CTRL_ARG_ADD_TARGET, CTRL_CMD_SET, NO_ADDR)
                    # control_write(fn_out, CTRL_ARG_DEL_TARGET, CTRL_CMD_SET, NO_ADDR)
                    control_write_defaults(fn_out)
                    logln("Reset configuration")

def control_write(fn, arg, typ, payload=""):
    """!
    @brief  Write to Wireshark control out fifo 

    @param  fn      Fifo to write in
    @param  arg     Control arg number
    @param  typ     Control command type
    @param  payload Payload
    """
    packet = bytearray()
    packet += struct.pack('>sBHBB', b'T', 0, len(payload) + 2, arg, typ)
    if sys.version_info[0] >= 3 and isinstance(payload, str):
        packet += payload.encode('utf-8')
    else:
        packet += payload
    fn.write(packet)

def control_write_defaults(fn_out):
    """!
    @brief  Initialize interface toolbar control values 
    
    @param  fn_out  Fifo to write in
    """
    global pri_phy, addr_filter_on, rssi_thr, pri_ch, ltk
    
    while not initialized:
        time.sleep(.1)  # Wait for initial control values
    
    # Write startup configuration to Toolbar controls
    for i in PRI_PHY_RANGE:
        control_write(fn_out, CTRL_ARG_PRI_PHY, CTRL_CMD_ADD, "%d" %i)
    control_write(fn_out, CTRL_ARG_PRI_PHY, CTRL_CMD_SET, str(pri_phy))
    
    # for i in ADDR_FILTER_ON_RANGE:
        # control_write(fn_out, CTRL_ARG_ADDR_FILTER_ON, CTRL_CMD_ADD, "%d" %i)
    # control_write(fn_out, CTRL_ARG_ADDR_FILTER_ON, CTRL_CMD_SET, str(addr_filter_on))
    
    for i in RSSI_THR_RANGE:
        control_write(fn_out, CTRL_ARG_RSSI_THR, CTRL_CMD_ADD, "%d" %i)
    control_write(fn_out, CTRL_ARG_RSSI_THR, CTRL_CMD_SET, str(rssi_thr))
    
    for i in PRI_CH_RANGE:
        control_write(fn_out, CTRL_ARG_PRI_CH, CTRL_CMD_ADD, "%d" %i)
    control_write(fn_out, CTRL_ARG_PRI_CH, CTRL_CMD_SET, str(pri_ch))
    
    control_write(fn_out, CTRL_ARG_LTK, CTRL_CMD_SET, ltk)

### CAPTURE SECTION

def extcap_capture(interface, fifo, control_in, control_out):
    """!
    @brief  Start the capture 
    
    @param  interface   Interface com port number
    @param  fifo        Fifo to write in packets
    @param  control_in  File to receive controls
    @param  control_out File to send controls
    """
    global fn_out
    
    try:
        with open(fifo, 'wb', 0) as fh:
            fh.write(pcap_header())
            
            if control_out is not None:
                fn_out = open(control_out, 'wb', 0)
                control_write(fn_out, CTRL_ARG_LOGGER, CTRL_CMD_SET, "Log started at " + time.strftime("%c") + "\n")
            
            ser.port = interface
            ser.close()
            
            if control_in is not None:
                # Start reading thread
                thread = Thread(target=control_read_thread, args=(control_in, fn_out))
                thread.start()
            
            if fn_out is not None:
                control_write_defaults(fn_out)
            
            ser.open()
            
            send_sniff_enable(ST_SNIFFER_DISABLE)
            time.sleep(1)
            send_sniff_enable(ST_SNIFFER_ENABLE)
            logln("Sniffer started on "+ interface + " at " + str(ser.baudrate) +" baud\n")
            
            while True:
                pcap, status = pcap_from_serial()
                if pcap is not None:
                    fh.write(pcap)
                    fh.flush()
                elif status == READ_FROM_SERIAL_NO_PACKET:
                    # try access the fifo just to enter the 'except' branch;
                    # this allows Wireshark to kill the extcap process
                    # when stopping the capture if no packets are read
                    # from the serial
                    try:
                        fh.write(bytearray("?"))
                    except:
                        logln("(no packet captured)")
    
    except Exception as e:
        #logln("An exception occurred: %s" %e)
        pass
    
    finally:
        if ser.is_open:
            send_sniff_enable(ST_SNIFFER_RESET)
            ser.close()
        
        logln("Sniffer stopped")
        
        thread.join()
        
        if fh is not None and not fh.closed:
            fh.close()
        
        if fn_out is not None:
            fn_out.close()
            fn_out = None

def extcap_close_fifo(fifo):
    """!
    @brief  Close file 

    @param  fifo  Fifo to close
    """
    fh = open(fifo, 'wb', 0)
    fh.close()

#### MAIN SECTION

def usage():
    """!
    @brief  Print extcap usage 
    """
    print("Usage: %s <--extcap-interfaces | --extcap-dlts | --extcap-interface | --extcap-config | --capture | --extcap-capture-filter | --fifo>" % sys.argv[0] )

if __name__ == '__main__':
    interface = ""
    option = ""
    
    parser = ArgumentParser(
            prog="Extcap Example",
            description="Extcap example program for Python"
            )
    
    # Extcap Arguments
    parser.add_argument("--capture", help="Start the capture routine", action="store_true" )
    parser.add_argument("--extcap-interfaces", help="Provide a list of interfaces to capture from", action="store_true")
    parser.add_argument("--extcap-interface", help="Provide the interface to capture from")
    parser.add_argument("--extcap-dlts", help="Provide a list of dlts for the given interface", action="store_true")
    parser.add_argument("--extcap-config", help="Provide a list of configurations for the given interface", action="store_true")
    parser.add_argument("--extcap-capture-filter", help="Used together with capture to provide a capture filter")
    parser.add_argument("--fifo", help="Use together with capture to provide the fifo to dump data to")
    parser.add_argument("--extcap-control-in", help="Used to get control messages from toolbar")
    parser.add_argument("--extcap-control-out", help="Used to send control messages to toolbar")
    parser.add_argument("--extcap-version", help="Shows the version of this utility", nargs='?', default="")
    parser.add_argument("--extcap-reload-option", help="Reload elements for the given option")
    
    # STM32WB09 specific Interface Arguments
    parser.add_argument("--pri_phy", help=PRI_PHY_LONG_MSG, type=int, choices=PRI_PHY_RANGE)
    parser.add_argument("--addr_filter_on", help=ADDR_FILTER_ON_LONG_MSG, type=int, choices=ADDR_FILTER_ON_RANGE)
    parser.add_argument("--rssi_thr", help=RSSI_THR_LONG_MSG, type=int, choices=RSSI_THR_RANGE)
    parser.add_argument("--pri_ch", help=PRI_CH_LONG_MSG, type=int, choices=PRI_CH_RANGE)
    parser.add_argument("--ltk", help=LTK_LONG_MSG)
    
    try:
        args, unknown = parser.parse_known_args()
    except argparse.ArgumentError as exc:
        print("%s: %s" % (exc.argument.dest, exc.message), file=sys.stderr)
        fifo_found = 0
        fifo = ""
        for arg in sys.argv:
            if arg == "--fifo" or arg == "--extcap-fifo":
                fifo_found = 1
            elif fifo_found == 1:
                fifo = arg
                break
        extcap_close_fifo(fifo)
        sys.exit(ERROR_ARG)
    
    if len(sys.argv) <= 1:
        parser.exit("No arguments given!")
    
    if args.extcap_version and not args.extcap_interfaces:
        extcap_version()
        sys.exit(0)
    
    if not args.extcap_interfaces and args.extcap_interface is None:
        parser.exit("An interface must be provided or the selection must be displayed")
    
    if args.extcap_interfaces or args.extcap_interface is None:
        extcap_interfaces()
        sys.exit(0)
    
    if len(unknown) > 1:
        print("Extcap Example %d unknown arguments given" % len(unknown))
    
    interface = args.extcap_interface
    
    # STM32WB09 specific assignments
    flags = 0x00
    if args.pri_phy != None:
        pri_phy = args.pri_phy
        flags = flags | 0x01
    if args.addr_filter_on != None:
        addr_filter_on = args.addr_filter_on
        flags = flags | 0x02
    if args.rssi_thr != None:
        rssi_thr = args.rssi_thr
        flags = flags | 0x04
    if args.pri_ch != None:
        pri_ch = args.pri_ch
        flags = flags | 0x08
    if args.ltk != None:
        ltk = args.ltk
        flags = flags | 0x10
    
    if args.extcap_reload_option and len(args.extcap_reload_option) > 0:
        option = args.extcap_reload_option
    
    if args.extcap_config:
        extcap_config(interface, option)
    elif args.extcap_dlts:
        extcap_dlts(interface)
    elif args.capture:
        if args.fifo is None:
            sys.exit(ERROR_FIFO)
        
        extcap_capture(interface, args.fifo, args.extcap_control_in, args.extcap_control_out)
    else:
        usage()
        sys.exit(ERROR_USAGE)
