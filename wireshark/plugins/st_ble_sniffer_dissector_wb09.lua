--[[
  ******************************************************************************
  * @file    st_ble_dissector.lua
  * @author  MCD Application Team
  * @brief   Dissector for the STM32 BLE Sniffer protocol
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2023 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
--]]

_G.debug = require("debug")

local HEADER_LEN_BYTES      = 12
local BOARD_ID_INDEX         = 0
local BOARD_ID_LENGTH        = 1
local TIMESTAMP_INDEX       = BOARD_ID_INDEX + BOARD_ID_LENGTH
local TIMESTAMP_LENGTH      = 4
local RSSI_INDEX            = TIMESTAMP_INDEX + TIMESTAMP_LENGTH
local RSSI_LENGTH           = 1
local PHY_INDEX             = RSSI_INDEX + RSSI_LENGTH
local PHY_LENGTH            = 1
local CHANNEL_INDEX         = PHY_INDEX + PHY_LENGTH
local CHANNEL_LENGTH        = 1
local FLAGS_INDEX           = CHANNEL_INDEX + CHANNEL_LENGTH
local FLAGS_LENGTH          = 1
local EVENT_COUNTER_INDEX   = FLAGS_INDEX + FLAGS_LENGTH
local EVENT_COUNTER_LENGTH  = 2
local EVENT_TYPE_INDEX      = EVENT_COUNTER_INDEX + EVENT_COUNTER_LENGTH
local EVENT_TYPE_LENGTH     = 1

local CRC_OK_BIT_INDEX = 0
local ENC_ON_BIT_INDEX = 1
local ENC_OK_BIT_INDEX = 2
local DIR_BIT_INDEX    = 3

ST_BLE = Proto("ST_BLE", "STMicroelectronics BLE sniffer header")

local f_board_id    = ProtoField.uint8("ST_BLE.board_id", "Board ID", base.DEC, nil, 0, "COM port number on Windows")
local f_timestamp   = ProtoField.uint32("ST_BLE.timestamp", "Timestamp (us)", base.DEC, nil, 0, "Timestamp in microseconds")
local f_rssi        = ProtoField.int8("ST_BLE.rssi", "RSSI (dBm)", base.DEC, nil, 0, "Received Signal Strength Indicator in decibel-milliwatts")
local phy_tfs       = { "-", "1M", "2M", "Coded S=8", "Coded S=2" }
local f_phy         = ProtoField.uint8("ST_BLE.phy", "PHY", base.DEC, phy_tfs, 0, "Physical layer")
local f_channel     = ProtoField.uint8("ST_BLE.channel", "Channel", base.DEC, nil, 0, "Channel index")
local f_flags       = ProtoField.uint8("ST_BLE.flags", "Flags", base.HEX, nil, 0, "Flags")
local f_evt_counter = ProtoField.uint16("ST_BLE.evt_counter", "Event counter", base.HEX, nil, 0, "Event counter")
local evt_type_tfs  = { "-", "Connection event", "Periodic event", "BIG event", "CIG event" }
local f_evt_type    = ProtoField.uint8("ST_BLE.evt_type", "Event type", base.DEC, evt_type_tfs, 0, "Event type")

local crc_ok_tfs    = { "Wrong", "OK" }
local f_crc_ok      = ProtoField.uint8("ST_BLE.crc_ok", ".... ...X CRC", base.None, crc_ok_tfs, 0, "Cyclic Redundancy Check")
local enc_on_tfs    = { "Off", "On" }
local f_enc_on      = ProtoField.uint8("ST_BLE.encryption_on", ".... ..X. Enc On", base.None, enc_on_tfs, 0, "Encryption On")
local enc_ok_tfs    = { "Wrong", "OK", "-" }
local f_enc_ok      = ProtoField.uint8("ST_BLE.encryption_ok", ".... .X.. Enc Ok", base.None, enc_ok_tfs, 0, "Encryption Ok")
local dir_tfs       = { "Peripheral -> Central", "Central -> Peripheral", "-" }
local f_dir         = ProtoField.uint8("ST_BLE.direction", ".... X... Direction", base.None, dir_tfs, 0, "Direction")

local f_time_diff   = ProtoField.uint16("ST_BLE.time_diff", "Time difference (us)", base.DEC, nil, 0, "Time interval from the previous packet in microseconds")

ST_BLE.fields = {f_board_id, f_timestamp, f_time_diff, f_rssi, f_phy, f_channel, f_flags, f_evt_counter, f_evt_type, f_crc_ok, f_enc_on, f_enc_ok, f_dir}

btle_dissector = Dissector.get("btle")

timestamps = {}
-- lengths = {}

function ST_BLE.dissector(buffer, pinfo, tree)
  length = buffer:len()
  if length == 0 then return end
  
  pinfo.cols.protocol = ST_BLE.name
  
  -- get the LL payload length
  -- lengths[pinfo.number] = buffer(PDU_LENGTH_INDEX, PDU_LENGTH_LENGTH):uint()
  
  local subtree = tree:add(ST_BLE, buffer(0, HEADER_LEN_BYTES), "STMicroelectronics BLE sniffer")
  
  subtree:add(f_board_id, buffer(BOARD_ID_INDEX, BOARD_ID_LENGTH))
  
  local timestamp = buffer(TIMESTAMP_INDEX, TIMESTAMP_LENGTH):uint()
  timestamps[pinfo.number] = timestamp
  subtree:add(f_timestamp, buffer(TIMESTAMP_INDEX, TIMESTAMP_LENGTH), timestamp)
  
  if pinfo.number > 1 then
    local time_diff = timestamp - timestamps[pinfo.number - 1]
    subtree:add_le(f_time_diff, buffer(TIMESTAMP_INDEX, TIMESTAMP_LENGTH), time_diff)
  else
    subtree:add_le(f_time_diff, buffer(TIMESTAMP_INDEX, TIMESTAMP_LENGTH), 0)
  end
  
  subtree:add(f_rssi, buffer(RSSI_INDEX, RSSI_LENGTH))
  
  local phy = buffer(PHY_INDEX, PHY_LENGTH):uint()
  local phy_idx = phy + 1
  subtree:add(f_phy, buffer(PHY_INDEX, PHY_LENGTH), phy_idx)
  
  subtree:add(f_channel, buffer(CHANNEL_INDEX, CHANNEL_LENGTH))
  
  local flags = buffer(FLAGS_INDEX, FLAGS_LENGTH):uint()
  local flags_item = subtree:add(f_flags, buffer(FLAGS_INDEX, FLAGS_LENGTH))
  
  subtree:add_le(f_evt_counter, buffer(EVENT_COUNTER_INDEX, EVENT_COUNTER_LENGTH))
  
  local evt_type_idx = buffer(EVENT_TYPE_INDEX, EVENT_TYPE_LENGTH):uint() + 1
  subtree:add_le(f_evt_type, buffer(EVENT_TYPE_INDEX, EVENT_TYPE_LENGTH), evt_type_idx)
  
  local crc_ok = bit.band(flags, 2 ^ CRC_OK_BIT_INDEX)
  local crc_idx = 1
  if crc_ok > 0 then
    crc_idx = 2
  end
  flags_item:add(f_crc_ok, buffer(FLAGS_INDEX, FLAGS_LENGTH), crc_idx)
  
  local enc_on = bit.band(flags, 2 ^ ENC_ON_BIT_INDEX)
  local enc_on_idx = 1
  if enc_on > 0 then
    enc_on_idx = 2
  end
  flags_item:add(f_enc_on, buffer(FLAGS_INDEX, FLAGS_LENGTH), enc_on_idx)
  
  local enc_ok = bit.band(flags, 2 ^ ENC_OK_BIT_INDEX)
  local enc_ok_idx = 3
  if enc_on > 0 then
    if enc_ok > 0 then
      enc_ok_idx = 2
    else
      enc_ok_idx = 1
    end
  end
  flags_item:add(f_enc_ok, buffer(FLAGS_INDEX, FLAGS_LENGTH), enc_ok_idx)
  
  local dir = bit.band(flags, 2 ^ DIR_BIT_INDEX)
  local dir_idx = 3
  local evt_type = buffer(EVENT_TYPE_INDEX, EVENT_TYPE_LENGTH):uint()
  if evt_type == 1 then
    if dir > 0 then
      dir_idx = 2
    else
      dir_idx = 1
    end
  end
  flags_item:add(f_dir, buffer(FLAGS_INDEX, FLAGS_LENGTH), dir_idx)
  
  btle_dissector:call(buffer:range(HEADER_LEN_BYTES, length - HEADER_LEN_BYTES):tvb(), pinfo, tree)
  
  return length
end

local wtap_encap_table = DissectorTable.get("wtap_encap")
wtap_encap_table:add(wtap.USER1, ST_BLE)