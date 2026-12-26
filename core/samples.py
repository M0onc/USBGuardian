"""固定样本，用来验证规则。不是本机插着的设备。"""


def cases():
    return [
        {
            "id": "ducky",
            "name": "复合键盘存储",
            "why": "同一设备同时暴露键盘和存储，并且输入速率过高。用来验证高危规则。",
            "device": {
                "id": "sample-ducky",
                "vendor_id": "0x1234",
                "product_id": "0x5678",
                "product": "复合输入设备",
                "device_class": 0,
                "interfaces": [
                    {"class": 3, "subclass": 1, "protocol": 1},
                    {"class": 8, "subclass": 6, "protocol": 80},
                ],
                "hid": {"input_rate": 35, "packet_size": 8},
                "storage": {"sector_size": 512},
            },
        },
        {
            "id": "sandisk",
            "name": "允许名单里的 U 盘",
            "why": "厂商 0x0781，扇区 512，只有存储接口。不应出高危。",
            "device": {
                "id": "sample-sandisk",
                "vendor_id": "0x0781",
                "product_id": "0x5581",
                "product": "授权 U 盘",
                "device_class": 0,
                "interfaces": [{"class": 8, "subclass": 6, "protocol": 80}],
                "storage": {"sector_size": 512},
            },
        },
        {
            "id": "nic",
            "name": "未登记 USB 网卡",
            "why": "MAC 不在白名单。应命中 R003。",
            "device": {
                "id": "sample-nic",
                "vendor_id": "0x0b95",
                "product_id": "0x1790",
                "product": "USB 网卡",
                "device_class": 2,
                "interfaces": [{"class": 2, "subclass": 6, "protocol": 0}],
                "network": {"mac": "aa:bb:cc:dd:ee:ff"},
            },
        },
    ]
