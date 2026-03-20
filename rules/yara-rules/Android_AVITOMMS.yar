import "androguard"

rule SHIELD_Android_AVITOMMS_Variant
{
	    meta:
        shield_engine = "Shield"
        shield_category = "yara-rules"

		author = "Jacob Soo Lead Re"
		date = "28-May-2016"
		description = "This rule SHIELD_try to detects Spy.Banker AVITO-MMS Variant"
		source = "https://blog.avast.com/android-banker-trojan-preys-on-credit-card-information"

	condition:
		(androguard.receiver(/AlarmReceiverKnock/) and 
		 androguard.receiver(/BootReciv/) and 
		 androguard.receiver(/AlarmReceiverAdm/))
		
}

rule SHIELD_Android_AVITOMMS_Rule2
{
	    meta:
        shield_engine = "Shield"
        shield_category = "yara-rules"

		author = "Jacob Soo Lead Re"
		date = "01-July-2016"
		description = "This rule SHIELD_try to detects Spy.Banker AVITO-MMS Variant"
		source = "https://blog.avast.com/android-banker-trojan-preys-on-credit-card-information"

	condition:
		androguard.service(/IMService/) and 
		androguard.receiver(/BootReciv/) and 
		androguard.permission(/android.permission.RECEIVE_BOOT_COMPLETED/i) and 
		androguard.permission(/android.permission.KILL_BACKGROUND_PROCESSES/i) and 
		androguard.permission(/android.permission.SEND_SMS/i) and
		androguard.permission(/android.permission.INTERNET/i)
}

