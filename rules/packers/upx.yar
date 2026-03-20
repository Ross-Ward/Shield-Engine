rule SHIELD_UPX_Packed
{
    meta:
        description = "Shield Engine - Detects UPX packed executables"
        author = "Shield Labs"
        severity = "info"

    strings:
        $upx_magic = "UPX!"
        $upx_section0 = "UPX0"
        $upx_section1 = "UPX1"
        $upx_section2 = "UPX2"

    condition:
        $upx_magic or ($upx_section0 and $upx_section1)
}
