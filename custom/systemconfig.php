<?php

class LibConfig
{
    /** @var string */
    public $mysqlServer = 'localhost';
    /** @var string */
    public $mysqlUser = 'vcms';
    /** @var string */
    public $mysqlPass = 'Userpass1234567890';
    /** @var string */
    public $mysqlDb = 'vcms';
    /** @var string */
    public $mysqlPort = '3308';

    /** @var string */
    public $verbindungName = 'K.St.V. Example';
    /** @var string */
    public $verbindungDachverband = 'KV';
    /** @var string */
    public $verbindungZusatz = '';
    /** @var string */
    public $verbindungStrasse = 'Musterstr. 20';
    /** @var string */
    public $verbindungPlz = '12345';
    /** @var string */
    public $verbindungOrt = 'Musterstadt';
    /** @var string */
    public $verbindungLand = '';
    /** @var string */
    public $verbindungTelefon = '+49 251 123456789';

    /** @var string */
    public $seiteBeschreibung = 'Katholischer Studentenverein Example im Kartellverband katholischer deutscher Studentenvereine (KV) zu Münster (Westf.)';
    /** @var string */
    public $seiteKeywords = 'Studentenverbindung, Universität, Verbindung, Studentenverein, Student';
    /** @var string */
    public $emailInfo = 'kontakt@example.net';
    /** @var string */
    public $emailWebmaster = 'webmaster@example.net';

    /** @var string */
    public $chargenSenior = 'x';
    /** @var string */
    public $chargenJubelSenior = 'x';
    /** @var string */
    public $chargenConsenior = 'vx';
    /** @var string */
    public $chargenScriptor = 'xx';
    /** @var string */
    public $chargenQuaestor = 'xxx';
    /** @var string */
    public $chargenFuchsmajor = 'FM';
    /** @var string */
    public $chargenFuchsmajor2 = 'FM 2';
    /** @var string */
    public $chargenAHVSenior = 'AH-x';
    /** @var string */
    public $chargenAHVConsenior = 'AH-vx';
    /** @var string */
    public $chargenAHVKeilbeauftragter = 'K';
    /** @var string */
    public $chargenAHVScriptor = 'AH-xx';
    /** @var string */
    public $chargenAHVQuaestor = 'AH-xxx';
    /** @var string */
    public $chargenHVVorsitzender = '';
    /** @var string */
    public $chargenHVKassierer = '';
    /** @var string */
    public $chargenArchivar = '';
    /** @var string */
    public $chargenRedaktionswart = 'Red.';
    /** @var string|null */
    public $chargenVOP = 'VOP';
    /** @var string|null */
    public $chargenVOVP = 'VOVP';
    /** @var string|null */
    public $chargenVVOP = 'VVOP';
    /** @var string|null */
    public $chargenVOPxx = 'VOPxx';
    /** @var string|null */
    public $chargenVOPxxx = 'VOPxxx';
    /** @var string|null */
    public $chargenVOPxxxx = 'VOPxxxx';

    /** @var string|null */
    public $timezone = 'Europe/Berlin';
    /** @var string */
    public $defaultHome = 'home';

    /** @var bool */
    public $keycloakEnabled = true;
    /** @var list<string> */
    public $keycloakAllowedIssuers = ['http://localhost:8700/realms/aktivenkasse2'];
    /** @var list<string> */
    public $keycloakAllowedAudiences = ['vcms'];
    /** @var string */
    public $keycloakPublicKey = 'MIIClzCCAX8CBgGZWJbtnTANBgkqhkiG9w0BAQsFADAPMQ0wCwYDVQQDDAR2Y21zMB4XDTI1MDkxNzE2NTAxMFoXDTM1MDkxNzE2NTE1MFowDzENMAsGA1UEAwwEdmNtczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMH06J/n7DRZC1RAMn7rFt4meZOfqoj5YMjWtMQZ6G84FM5arcBUsLz0iphzdL53uty8GIE++2ADmv4nk3kOtYBJRqui6a5gUwG7LGrxI9qA6kvHlvL9bKKJOHBcwb0lAzEwkjLGbMvqOlOeuWXCoD6sWCsqV6UmXdK2FFB7U3paREE/7cNiCg+Rbvbxs/mBfkysyUPWXUbkcmR4brpDa0KiseuEcH8KmWF/6zASP8akYavGaxe2p9eWxDim6eb5wTWuDIueqCL2JqMjIuXGSVywIApWvPgRCXGBjVvh63RCmGtSSH/u4H8mvwh5eboXs6tj8mTgGPI27hPKEUKrLfkCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEApfMWURnJ/iLwJuekxcluYe7h39shD8AzIWoNGw+lpwB/tMJQb41/Xl/RZ5dO0RSAxxw+w/JrFTLRdePIcOZ9X0+Ls0UA0bN+AYJUgyRJZMNwDXeHPjZKgv2gd1bg3RvChkM8nbxOzaK2ODm0PIc/jhdIR8qOanuMEOQw/edeUOBgC9iAjAQFYfwPQt/B3+OWreqE5ffvO2pDYrxBqglxINhMFwr6rufbjzlrfvrCEawxcFMmC/O6rcRIKNGhjadZCZJJ1BNMEA+BBDoCznlb+3vbV5Z8JtmvnO8HRSaUaODy6TdE1gpPDGHcEZuJYB9xZA+mh2ya0zfOIKh/vxHHlw==';
    /** @var string */
    public $keycloakDefaultGroup = 'Y';
    /** @var string */
    public $keycloakClientId = 'vcms';
    /** @var string */
    public $keycloakClientSecret = 'bbhoiYspz2nyZEYVXim4x3hu35pD8wvg';
    /** @var string */
    public $keycloakClientAuthMethod = 'post';

    /*
    * By default the winter semester runs from October to March and the summer semester from April to October.
    * Normally no adjustments are needed; the further description only applies to the following special cases:
    * ONLY IF SEMESTERS SHOULD LIE IN OTHER MONTHS OR SEMESTERS OTHER THAN WS & SS ARE WANTED,
    * The following comment lines can be uncommented to configure which semesters lie in which months:
    *
    * In the example, since year 0 the summer semester (SS) runs from month 4 (April) to month 9 (September) and
    * the winter semester (WS) from month 10 (October) to month 3 (March), and since 2008 the first term (FT)
    * from month 1 (January) to month 6 (June) and the second term (ST) from month 7 (July) to month 12 (December).
    *
    * The example can be modified: further years can be added;
    * Semester prefixes (SS, WS, FT, ST, ...) can be changed, but they may only consist of EXACTLY 2 characters from a-z and A-Z.
    * Each year must also contain EXACTLY 12 months or 12 semester prefixes! Year 0 must be present.
    */
    // var $semestersConfig = array(
    //	0 		=> array('WS', 'WS', 'WS', 'SS', 'SS', 'SS', 'SS', 'SS', 'SS', 'WS', 'WS', 'WS'),
    //	2008 	=> array('FT', 'FT', 'FT', 'FT', 'FT', 'FT', 'ST', 'ST', 'ST', 'ST', 'ST', 'ST')
    // );
}
