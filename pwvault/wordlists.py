"""Small built-in dictionaries used by the entropy analyser.

The lists are ordered roughly by popularity: a word's position (rank) is used
to estimate how quickly an attacker's dictionary would reach it.
"""

COMMON_PASSWORDS_TEXT = """
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
123123 baseball abc123 football monkey letmein 696969 shadow master 666666
qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212
000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter
buster soccer harley batman andrew tigger sunshine iloveyou 2000 charlie
robert thomas hockey ranger daniel starwars klaster 112233 george computer
michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777
pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer
love ashley nicole chelsea biteme matthew access yankees 987654321 dallas
austin thunder taylor matrix welcome admin login passw0rd password1 password123
qwerty123 iloveyou1 princess1 admin123 welcome1 football1 abc123456 123abc letmein1
changeme secret default root toor guest test test123 hello hello123 whatever
trustme flower hottie lovely babygirl liverpool arsenal cookie banana chocolate
samsung google apple microsoft facebook linkedin twitter qwerty1 qwertyu 1q2w3e4r
1q2w3e 1q2w3e4r5t q1w2e3r4 zaq12wsx zaq1zaq1 !qaz2wsx qweasd qweasdzxc asdzxc asdfghjkl
1qazxsw2 qazwsxedc 147258369 147258 159357 123654 789456 456789 987654 135790
passport p@ssw0rd p@ssword pa55word pa$$word abcd1234 abcdef abcdefg
aa123456 a123456 a1b2c3 a1b2c3d4 asd123 qwe123 zxc123 1234qwer qwer1234 0987654321
11223344 121314 112211 123123123 102030 101010 202020 999999 888888 222222 333333 444444
lol123 iloveu loveme lovelove myspace1 sunshine1 shadow1 monkey1 dragon1 master1
superman1 batman1 charlie1 jordan23 michael1 jessica1 ashley1 baseball1 hockey1 soccer1
blink182 pokemon naruto minecraft fortnite roblox snoopy tinkerbell barbie spiderman
starwars1 hello1 freedom1 whatever1 computer1 internet server oracle
mysql postgres administrator adminadmin user user123 demo temp temp123 sample
qwerty12 qwerty1234 password12 password1234 passwort motdepasse contrasena senha
"""

COMMON_WORDS_TEXT = """
love baby angel dragon monkey tiger lion eagle shadow sunshine flower summer winter spring autumn fall
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday
red blue green yellow black white orange purple pink silver gold golden brown grey gray
dog cat horse bear wolf fox bird fish shark snake rabbit bunny panda puppy kitty kitten pony
apple banana cherry lemon peach mango berry strawberry cookie candy sugar honey chocolate coffee pizza
football soccer baseball basketball hockey tennis golf rugby cricket boxing racing
star moon sun sky rain snow storm thunder lightning fire water earth wind ice stone rock
king queen prince princess knight lord god jesus christ devil demon ghost magic wizard
house home family friend friends mother father mom dad sister brother son daughter
heart soul life death dream hope faith peace happy smile money cash power energy
music guitar piano metal jazz dance party movie game games player gamer
computer internet network system security secret private access welcome hello
master admin user login password pass word code key lock door
car truck bike road city town street park beach ocean river lake mountain island forest garden
school college student teacher office work job boss
america usa canada london paris texas california florida chicago boston
michael john david james robert william richard joseph thomas charles chris daniel matthew anthony mark
jennifer jessica ashley sarah emily amanda melissa nicole michelle elizabeth maria anna lisa laura
alex sam max jack ben tom nick mike joe dan steve kevin brian jason eric adam ryan
charlie buddy rocky lucky sunny daisy bella molly lucy maggie sophie chloe
superman batman spiderman ironman hulk matrix starwars pokemon mario zelda sonic
crazy cool sweet sexy hot fun funny pretty beautiful little big super mega ultra
one two three four five six seven eight nine ten hundred thousand million
first last best better good bad evil dark light night day time year
nothing something everything forever always never thanks please
correct horse battery staple troubadour monkey ninja pirate rainbow unicorn butterfly
"""


def _ranked() -> tuple[dict[str, int], int]:
    ranked: dict[str, int] = {}
    for word in COMMON_PASSWORDS_TEXT.split():
        ranked.setdefault(word.lower(), len(ranked) + 1)
    n_passwords = len(ranked)
    for word in COMMON_WORDS_TEXT.split():
        ranked.setdefault(word.lower(), len(ranked) + 1)
    return ranked, n_passwords


#: word -> rank (1 = most common). Ranks <= N_COMMON_PASSWORDS are passwords.
RANKED_WORDS, N_COMMON_PASSWORDS = _ranked()
MAX_WORD_LENGTH = max(len(w) for w in RANKED_WORDS)
