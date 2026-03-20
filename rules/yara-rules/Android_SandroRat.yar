import "androguard"


rule SHIELD_SandroRat
{
	    meta:
        shield_engine = "Shield"
        shield_category = "yara-rules"

		author = "Jacob Soo Lead Re"
		date = "21-May-2016"
		description = "This rule SHIELD_detects SandroRat"
		source = "https://blogs.mcafee.com/mcafee-labs/sandrorat-android-rat-targeting-polish-banking-users-via-e-mail-phishing/"

	condition:
		androguard.activity(/net.droidjack.server/i) 
}

