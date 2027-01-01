/*
 * ETERNAL REALMS module.
 * Content (monsters/items/skills/classes/races/backgrounds/locations/quests,
 * story chapter 1, dungeon layout) lives as editable TSV/TXT files on SD
 * under /ETERNAL_REALMS/. On first start, defaults are written to SD.
 * Story scenes and dungeon rooms are streamed from SD on demand; the small
 * definition tables are cached. Saves: 3 slots with FNV checksum + backup,
 * written via temp file + rename.
 */
#include "EternalRealms.h"

#include <SD.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "EventLog.h"

namespace {

// ------------------------------------------------------------ content ---
struct Mon {
    String name, desc;
    int lvl = 1, hp = 10, atk = 2, def = 0, exp = 10, g0 = 0, g1 = 0, loot = -1, lootCh = 0, weak = 0, beh = 0;
    bool boss = false;
};
struct Item {
    String name, desc;
    int type = 0, slot = -1, rarity = 0, dmg = 0, def = 0, stat = -1, val = 0, healHp = 0, healMp = 0, price = 0, reqLvl = 1;
};
struct Skill {
    String name, desc;
    int reqLvl = 1, path = 0, costKind = 0, cost = 0, mult = 100, elem = 0, effect = 0, cd = 0;
};
struct Cls {
    String name, reqText;
    int stage = 0, path = 0, reqLvl = 1, rStr = 0, rInt = 0, rAgi = 0, reqFlag = 0, bStat = -1, bVal = 0;
};
struct Race {
    String name, desc;
    int mod[6] = {0, 0, 0, 0, 0, 0};
};
struct Bg {
    String name, desc;
    int coins = 0, item = -1;
    int modA = -1, modB = -1;  // stat indices +1 each (two fields packed below in loader: stat1,stat2)
};
struct Loc {
    String name, region, desc;
    int danger = 1, gatherItem = -1, shop = 0, inn = 0, dungeon = 0;
};
struct Quest {
    String name, desc;
    int type = 0, target = 1, rExp = 0, rGold = 0, rItem = -1;
};
struct Room {
    String name, text;
    int kind = 0, mon = -1, loot = -1, qty = 1;
};

std::vector<Mon> gMons;
std::vector<Item> gItems;
std::vector<Skill> gSkills;
std::vector<Cls> gClasses;
std::vector<Race> gRaces;
std::vector<Bg> gBgs;
std::vector<Loc> gLocs;
std::vector<Quest> gQuests;
std::vector<Room> gRooms;  // loaded lazily per dungeon start (small)

const char* kRoot = "/ETERNAL_REALMS";

// ------------------------------------------------------------- defaults ---
const char* kMonstersTsv =
    "Cave Slime|1|18|3|0|12|2|6|0|40|0|0|0|A wobbling blob of ooze.\n"
    "Cave Rat|1|14|4|0|14|1|5|1|30|0|0|0|Fast and bitey.\n"
    "Goblin|2|26|5|1|22|4|12|3|35|0|0|0|A sneaky green thief.\n"
    "Forest Wolf|3|38|7|1|34|3|10|-1|0|0|0|0|Hunts in packs.\n"
    "Giant Spider|4|46|8|2|48|5|14|4|30|5|2|0|Eight legs, no mercy.\n"
    "Skeleton|5|55|9|3|60|6|18|-1|0|0|0|0|Rattling bones.\n"
    "Bandit|6|68|11|3|75|12|30|5|35|0|0|0|Desperate and armed.\n"
    "Zombie|7|85|10|2|80|8|20|-1|0|5|1|0|Slow, relentless.\n"
    "Orc Brute|8|110|14|4|110|10|26|6|35|0|0|0|Muscle with an axe.\n"
    "Dire Wolf|8|105|15|3|120|8|22|4|40|0|2|0|Larger and meaner.\n"
    "Walking Treant|9|135|13|6|140|10|30|7|25|1|1|0|Ancient tree guardian.\n"
    "Harpy|10|95|14|2|150|14|36|-1|0|0|2|0|Screaming wings.\n"
    "Banshee|12|120|17|4|190|16|40|-1|0|6|0|0|A wailing spirit.\n"
    "Stone Golem|13|190|15|9|230|18|44|-1|0|0|1|0|Slow, nearly unbreakable.\n"
    "Wyvern|15|210|20|5|300|30|70|29|25|3|0|0|Poison sting.\n"
    "Vampire Thrall|16|180|21|6|330|40|90|9|30|4|0|0|Serves the night.\n"
    "Goblin Chieftain|5|95|10|3|120|25|50|3|100|0|0|1|Boss of the catacomb goblins.\n"
    "Spider Queen|12|300|18|6|450|60|140|8|100|1|3|1|Mother of the deep nest.\n"
    "Grave Warden|18|430|24|9|650|80|200|10|100|4|3|1|Guardian of the old crypt.\n"
    "Young Dragon|20|520|28|10|850|120|300|28|100|1|0|1|The mountain terror.\n";

const char* kItemsTsv =
    "Healing Potion|0|-1|1|0|0|-1|0|40|0|25|1|A fizzy red tonic.\n"
    "Greater Healing Potion|0|-1|3|0|0|-1|0|100|0|80|5|A powerful brew.\n"
    "Mana Potion|0|-1|1|0|0|-1|0|0|40|25|1|Restores magic.\n"
    "Antidote|0|-1|2|0|0|-1|0|10|0|40|3|Cures poison.\n"
    "Worn Sword|1|0|0|3|0|-1|0|0|0|5|1|Chipped but serviceable.\n"
    "Iron Sword|1|0|1|6|0|-1|0|0|0|60|2|A solid blade.\n"
    "Iron Axe|1|0|1|8|0|-1|0|0|0|70|3|Heavy chopping power.\n"
    "Oak Staff|1|0|1|2|0|3|2|0|0|55|2|Boosts your spells.\n"
    "Apprentice Wand|1|0|2|3|0|3|3|0|0|120|4|Hums with power.\n"
    "Steel Longsword|1|0|3|11|0|0|1|0|0|220|6|A knight's blade.\n"
    "Frostfang|1|0|4|14|0|1|5|0|0|450|9|Slows foes it bites.\n"
    "Wooden Shield|2|1|0|0|2|-1|0|0|0|30|1|Better than nothing.\n"
    "Iron Shield|2|1|2|0|4|-1|0|0|0|110|4|A sturdy wall.\n"
    "Cloth Garb|2|3|0|0|1|-1|0|0|0|10|1|Rags with ambition.\n"
    "Leather Armor|2|3|1|0|3|-1|0|0|0|90|2|Stitched toughness.\n"
    "Steel Chestplate|2|3|3|0|7|-1|0|0|0|320|7|Forged for war.\n"
    "Iron Helm|2|2|1|0|2|-1|0|0|0|70|3|Mind the horns.\n"
    "Leather Boots|2|5|1|0|1|1|1|0|0|50|2|Quiet steps.\n"
    "Traveler Cloak|3|9|2|0|1|1|2|0|0|85|3|Smells of rain.\n"
    "Copper Ring Str|3|6|1|0|0|0|1|0|0|65|2|A warm little band.\n"
    "Sapphire Ring|3|6|3|0|0|3|2|0|0|200|6|Cold blue power.\n"
    "Lucky Charm|3|8|2|0|0|5|2|0|0|95|3|Luckier than most.\n"
    "Amulet of Vigor|3|8|3|0|0|2|3|0|0|210|6|Heartbeat steady.\n"
    "Healing Herb|4|-1|0|0|0|-1|0|0|0|8|1|Gathered greens.\n"
    "Iron Ore|4|-1|0|0|0|-1|0|0|0|10|1|Heavy grey stones.\n"
    "Mana Crystal|4|-1|3|0|0|-1|0|0|0|60|4|It pulses faintly.\n"
    "Wolf Pelt|4|-1|0|0|0|-1|0|0|0|14|1|Unwashed, warm.\n"
    "Goblin Ear|4|-1|0|0|0|-1|0|0|0|9|1|Gross trophy.\n"
    "Dragon Scale|4|-1|5|0|0|-1|0|0|0|400|12|Impossibly hard.\n"
    "Monster Core|4|-1|3|0|0|-1|0|0|0|55|5|Pure essence.\n"
    "Ancient Wood|4|-1|2|0|0|-1|0|0|0|18|1|Old-growth timber.\n"
    "Old Iron Key|5|-1|1|0|0|-1|0|0|0|0|1|For the catacomb gate.\n"
    "Spellblade Manual|5|-1|4|0|0|-1|0|0|0|0|1|Ancient sword-magic lore.\n"
    "Dragon Egg|5|-1|5|0|0|-1|0|0|0|0|15|A warm promise.\n";

const char* kSkillsTsv =
    "Power Strike|Heavy sword blow.|1|1|1|8|160|0|0|2\n"
    "Shield Wall|Brace and reduce the next hit.|1|1|1|6|0|0|2|3\n"
    "Whirlwind|Spinning strike.|6|1|1|14|130|0|0|3\n"
    "Magic Bolt|Pure mana dart.|1|2|0|5|140|0|0|0\n"
    "Fireball|Explosive flame.|4|2|0|10|200|1|0|2\n"
    "Frost Lance|Piercing shard of ice.|4|2|0|10|180|2|0|2\n"
    "Lightning Chain|Arcing bolt.|8|2|0|16|220|3|0|3\n"
    "Arcane Shield|Barrier of mana.|3|2|0|8|0|0|2|3\n"
    "Backstab|Strike a full-hp foe's back.|1|3|1|6|180|0|0|2\n"
    "Shadowstep|Vanish and dodge the next hit.|4|3|1|10|0|0|4|3\n"
    "Poison Blade|Coat your blade.|3|3|1|8|60|5|3|3\n"
    "Ranger Shot|Precise bow shot.|2|3|1|6|150|0|0|0\n"
    "Smite|Holy judgment.|2|4|0|8|170|4|0|2\n"
    "Heal|Restore health with light.|1|4|0|12|0|4|1|2\n"
    "Natures Mend|Heal and cleanse poison.|5|4|0|10|0|4|1|3\n"
    "Summon Wolf|Call a spectral wolf.|3|5|0|15|80|0|3|3\n"
    "Flame Sprite|Burning familiar strikes.|5|5|0|12|120|1|3|3\n"
    "Dash Strike|Blinding rush attack.|2|0|1|7|150|0|0|1\n"
    "Focus|Next attack crits.|1|0|0|4|0|0|0|2\n"
    "Gather Boost|Find twice as much when gathering.|2|0|0|0|0|0|0|0\n"
    "Campcraft|Safer rests, fewer ambushes.|3|0|0|0|0|0|0|0\n"
    "Steam Burst|Fire after frost overload.|9|6|0|18|260|1|0|4\n"
    "Titan Resolve|Become immovable briefly.|10|1|1|12|0|0|2|4\n"
    "Meteor|Cataclysm from the sky.|14|2|0|30|340|1|0|5\n";

const char* kClassesTsv =
    "Apprentice|0|0|1|0|0|0|0|-1|0|Starting point.\n"
    "Warrior|1|1|3|0|0|0|0|0|1|Strength path.\n"
    "Mage|1|2|3|0|0|0|0|3|1|Intellect path.\n"
    "Rogue|1|3|3|0|0|0|0|1|1|Agility path.\n"
    "Cleric|1|4|3|0|0|0|0|4|1|Faith path.\n"
    "Summoner|1|5|3|0|0|0|0|3|1|Bonds path.\n"
    "Swordsman|2|1|10|0|0|0|0|0|2|Master of the blade.\n"
    "Guardian|2|1|10|0|0|0|0|2|2|Shield and stance.\n"
    "Berserker|2|1|10|15|0|0|0|0|2|Rage rewards.\n"
    "Elementalist|2|2|10|0|15|0|0|3|2|Fire, frost, storm.\n"
    "Necromancer|2|2|10|0|0|0|0|3|2|Command the dead.\n"
    "Arcane Scholar|2|2|10|0|0|0|0|4|2|Deep lore.\n"
    "Assassin|2|3|10|0|0|15|0|1|2|One cut.\n"
    "Shadow Dancer|2|3|10|0|0|0|0|1|2|Untouchable.\n"
    "Ranger|2|3|10|0|0|13|0|1|2|Bow and trail.\n"
    "Priest|2|4|10|0|0|0|0|4|2|Light heals.\n"
    "Paladin|2|4|10|12|0|0|0|0|1|Oath-bound knight.\n"
    "Druid|2|4|10|0|0|0|0|4|2|Wild shapes.\n"
    "Beast Tamer|2|5|10|0|0|0|0|1|2|Animal bonds.\n"
    "Spirit Caller|2|5|10|0|0|0|0|4|2|Voices beyond.\n"
    "Demonologist|2|5|10|0|15|0|0|3|2|Dangerous pacts.\n"
    "Spellblade|2|6|8|12|15|0|1|3|1|Trial of Two Paths.\n"
    "Battle Mage|2|6|10|0|15|0|0|3|1|War and spellcraft.\n"
    "Shadow Knight|2|6|10|12|0|12|2|0|1|Dark sworn blade.\n"
    "Arcane Archer|2|6|10|0|12|15|0|1|1|Enchanted arrows.\n"
    "Voidwalker|3|7|14|0|18|0|3|3|2|Secret of the deep.\n"
    "Dragon Sovereign|3|7|16|0|0|0|4|0|2|Scale-born power.\n"
    "Chronomancer|3|7|16|0|0|0|5|4|2|Time bends.\n"
    "Eternal Knight|3|7|20|0|0|0|6|2|2|End of the road.\n";

const char* kRacesTsv =
    "Human|0|0|0|0|0|0|Versatile and stubborn.\n"
    "Elf|0|2|-1|1|0|0|Keen eyes, light bones.\n"
    "Dark Elf|0|1|-1|2|0|0|Of the deep places.\n"
    "Dwarf|1|0|2|0|0|0|Stone-hearted miners.\n"
    "Beastkin|1|2|0|-1|0|0|Sharp senses and claws.\n"
    "Dragonkin|2|0|1|0|-1|0|Scales and old fire.\n"
    "Orc|3|0|0|-1|-1|0|Born for the front line.\n"
    "Halfling|0|2|-1|0|0|2|Small, lucky, quick.\n";

const char* kBgsTsv =
    "Village Orphan|0|0|-1|-1|55|-1|Grew up fast.\n"
    "Former Apprentice|0|0|3|5|20|-1|Learned a trade.\n"
    "Fallen Noble|0|0|4|5|80|-1|Lost everything but pride.\n"
    "Traveling Merchant|0|0|5|5|120|1|Knows every road's price.\n"
    "Former Soldier|1|1|0|2|15|4|Marched, fought, survived.\n"
    "Unknown Origin|0|0|3|4|30|-1|Nobody knows. Least of all you.\n";

const char* kLocsTsv =
    "Emberfall Village|Greenfall Plains|Smoke, bread and watchful eyes.|1|23|1|1|0\n"
    "Whispering Forest|Greenfall Plains|Trees murmur in the wind.|3|23|0|0|0\n"
    "Greenfall Plains|Greenfall Plains|Wind over endless grass.|1|-1|0|0|0\n"
    "Old Watchtower|Ironpeak Foothills|Broken stones above the valley.|4|24|0|0|0\n"
    "Ironpeak Foothills|Ironpeak Mountains|Ore glints in black rock.|5|24|0|0|0\n"
    "Ironhold City|Ironpeak Mountains|Guild banners and forges.|2|-1|2|1|0\n"
    "Ruins of Eldoria|The Forgotten Kingdom|Columns drunk on ivy.|9|-1|0|0|0\n"
    "Sunken Coast|Sunken Coast|Salt wind and drowned wrecks.|7|-1|0|0|0\n"
    "Frostveil North|Frostveil North|White silence and biting cold.|11|-1|0|0|0\n"
    "Ashen Wastes|Ashen Wastes|Grey ash like fallen snow.|13|-1|0|0|0\n"
    "Forgotten Catacombs|Eldoria Deeps|The dungeon mouth yawns.|4|-1|0|0|1\n"
    "Dragon Rest|Ashen Wastes|Bones of giants, warm wind.|17|29|0|0|0\n";

const char* kQuestsTsv =
    "The Awakening|Speak with Elder Maren in Emberfall.|0|1|40|0|-1\n"
    "Slime Trouble|Defeat cave slimes (0/3).|1|3|30|5|-1\n"
    "Into the Dark|Reach the third room of the catacombs.|2|3|80|10|-1\n"
    "Queen of the Deep|Defeat the Spider Queen.|3|1|250|60|8\n"
    "The Herbalist|Gather healing herbs (0/3).|4|3|35|8|-1\n"
    "Pelt Work|Bring wolf pelts x2 (defeat wolves).|5|2|45|12|-1\n"
    "Getting Stronger|Reach level 5.|6|5|60|0|-1\n"
    "First Craft|Craft a healing potion.|7|1|40|0|-1\n"
    "Guildsat|Join the Adventurers Guild in Ironhold.|8|1|70|20|-1\n"
    "Northward|Visit Frostveil North.|9|1|90|25|-1\n"
    "The Ironhold Road|Reach Ironhold City.|10|1|50|0|-1\n"
    "Deeper Dark|Reach the last room of the catacombs.|11|1|150|40|-1\n"
    "Secrets of the Deep|Find the hidden niche in the catacombs.|12|1|120|30|20\n"
    "The Council|Decide Ironhold's future at the council hearing.|13|1|100|50|-1\n"
    "Dragonslayer|Defeat the Young Dragon at Dragon Rest.|14|1|400|150|28\n"
    "Into the Abyss|Descend the Ashen Rift.|15|1|180|60|-1\n"
    "The Terminal|Activate the ancient terminal in Eldoria.|16|1|250|0|25\n"
    "The Eternal Gate|Defeat the Grave Warden.|17|1|600|300|-1\n";

const char* kCatacombsTsv =
    "Gatehouse|Cold air breathes up the stair.|0|-1|-1|1\n"
    "Rat Warren|Scratching in the dark.|0|1|-1|1\n"
    "Trap Corridor|Tripwires glint faintly.|1|-1|-1|1\n"
    "Looted Vault|An old chest, forced long ago.|2|-1|5|1\n"
    "Bone Gallery|Skeletons lean from niches.|0|5|-1|1\n"
    "Lever Chamber|Two levers: sun and moon.|3|-1|20|1\n"
    "Chieftain's Den|Goblin drums.|4|16|-1|1\n"
    "Shrine of Rest|Still water, calm stone.|5|-1|0|1\n"
    "Broodmother's Chamber|Silk, chitin, hunger.|4|17|-1|1\n";

const char* kChapter1Txt =
    "@scene intro\n"
    "You wake with mud in your mouth and a word burning behind your eyes:\n"
    "SYSTEM.\n\n"
    "Emberfall village. That much you remember. The harvest festival, the\n"
    "lanterns, running from the Miller's boys... then nothing. Now the whole\n"
    "village smells of smoke, and everyone is staring at the sky like it owes\n"
    "them money.\n\n"
    "A blue window hangs in the air in front of you, visible only to you:\n\n"
    "THE WORLD SYSTEM HAS NOTICED YOU.\n"
    "POTENTIAL: UNKNOWN\n"
    "AWAKENING IN PROGRESS...\n"
    "@scene elder\n"
    "Elder Maren finds you by the well. Her cane taps the stones like a\n"
    "slow drum.\n\n"
    "\"You fell from the festival bridge three days ago,\" she says. \"The\n"
    "healer says you should be dead. Instead you talk in your sleep about\n"
    "windows and numbers.\"\n\n"
    "She studies you the way farmers study weather.\n\n"
    "\"The slimes have come back to the fields, boy/girl. Big ones. And the\n"
    "old catacombs under the hill - our grandparents sealed them, but the\n"
    "seal is breaking. Something down there is waking up.\"\n\n"
    "She presses an old iron key into your hand. It is warm.\n\n"
    "\"Show me you are more than a story we tell, and I will tell you the\n"
    "rest. Clear the slimes from the south field first.\"\n"
    "@scene catacombs_intro\n"
    "The Forgotten Catacombs breathe cold air through a cracked gatehouse\n"
    "stair. Your iron key turns like it remembers this lock.\n\n"
    "Somewhere below, something vast shifts in its sleep. The blue window\n"
    "flickers:\n\n"
    "DUNGEON DETECTED: THE FORGOTTEN CATACOMBS\n"
    "RECOMMENDED LEVEL: 3+\n"
    "@scene boss_intro\n"
    "The Broodmother unfolds from the ceiling like a closing flower.\n"
    "Eight eyes. Eight blades. One hunger.\n\n"
    "\"Little system-touched thing,\" she hisses, delighted.\n"
    "\"You smell of beginnings. I shall enjoy ending you.\"\n"
    "@scene victory\n"
    "The Spider Queen dies like a falling tower - all at once, and then\n"
    "in pieces.\n\n"
    "Silence. Then dripping water. Then, faintly, your own heartbeat.\n\n"
    "The blue window blooms gold:\n\n"
    "DUNGEON CLEARED: THE FORGOTTEN CATACOMBS\n"
    "THE WORLD SYSTEM IS PLEASED.\n"
    "CLASS PATHS WILL OPEN AT LEVEL 3.\n\n"
    "Above ground, Emberfall is waiting. The adventure has truly begun.\n"
    "@scene shrine\n"
    "A shrine to a forgotten goddess. The water is clear and cold.\n"
    "You drink deeply. Wounds close like grateful doors.\n";

const char* kChapter2Txt =
    "@scene ironhold\n"
    "Ironhold City rises from the black rock like a fist. Forge-smoke,\n"
    "banner-red, and a thousand negotiations.\n\n"
    "The Adventurers Guildhall dominates the square - three stories of\n"
    "oak and ambition. Inside, the notice board groans under contracts:\n"
    "rats in the cellars, wolves on the roads, dragon sign in the north.\n"
    "@scene guild_oath\n"
    "The Guildmaster stamps your hand with a raven seal. It stings.\n\n"
    "\"You are Guild now,\" she says. \"Your kills are logged, your debts\n"
    "are remembered, and when the north burns, you answer.\"\n\n"
    "Somewhere behind your eyes, the blue window lights up:\n"
    "FACTION JOINED: ADVENTURERS GUILD\n"
    "CLASS PATHS AVAILABLE AT LEVEL 3.\n";
const char* kChapter3Txt =
    "@scene ancient_dungeon\n"
    "Guildmaster Corra unrolls a chart older than Ironhold itself.\n\n"
    "\"The Forgotten Catacombs predate the kingdoms,\" she says.\n"
    "\"Something down there changed the dungeon's rules last month -\n"
    "rooms that were solid are open. Secret niches. A second brood.\n\n"
    "Go back down. Map the deep rooms. And whatever you find behind\n"
    "the moon lever - bring it to me, not to the collectors.\"\n"
    "@scene depths\n"
    "Deeper than you went before, the stone changes color: black,\n"
    "then blacker. The blue window flickers with static, almost like\n"
    "it is reading something written on the walls...\n\n"
    "OLD SCRIPT: THE SYSTEM REMEMBERS EVERY DOOR.\n";
const char* kChapter4Txt =
    "@scene kingdoms\n"
    "The council chamber smells of wax and old grudges. Kingdoms speak\n"
    "through envoys: the Crown of Aldemar wants the dungeon sealed and\n"
    "taxed; the Free Cities want it open and free.\n\n"
    "Both sides offer you gold. Both sides offer you a future.\n"
    "The Guildmaster waits for your word - this decision will echo.\n"
    "@scene kingdoms_royal\n"
    "You kneel when you should stand, and the Crown notices both.\n"
    "Aldemar grants you a patent, a purse, and the right to operate\n"
    "under the royal seal. The Free Cities sour visibly.\n\n"
    "FACTION ALIGNMENT: ROYAL ORDER\n"
    "@scene kingdoms_free\n"
    "You refuse the kneeling and the leash with it. The Free Cities'\n"
    "envoy laughs like a bell: \"Then run your delves free, little\n"
    "system-child. The roads remember who freed them.\"\n\n"
    "FACTION ALIGNMENT: FREE CITIES\n";
const char* kChapter5Txt =
    "@scene dragon_war\n"
    "Dragon Rest. The wind smells of sulfur and old coins.\n\n"
    "Something enormous breathes in the ash fields beyond the ridge -\n"
    "slow, patient, ancient. The blue window warns you in letters of\n"
    "fire:\n\n"
    "WARNING: APEX PREDATOR DETECTED\n"
    "RECOMMENDED LEVEL: 16+\n"
    "@scene dragon_victory\n"
    "The Young Dragon dies the way mountains do: all at once, and then\n"
    "for a long time afterward.\n\n"
    "From its hoard of bones and bright things, one scale catches your\n"
    "hand like it has been waiting centuries to be picked up.\n\n"
    "ITEM ACQUIRED: DRAGON SCALE\n";
const char* kChapter6Txt =
    "@scene abyss\n"
    "The Ashen Rift breathes cold from the world's wound. Every step\n"
    "down, the whispering gets a grammar.\n\n"
    "The blue window stutters:\n\n"
    "SYSTEM INTEGRITY: 87%\n"
    "DESCENT ADVISED: NEVER\n"
    "DESCENT TAKEN: ANYWAY\n"
    "@scene abyss_truth\n"
    "At the bottom there are no demons. There is a door.\n\n"
    "Behind it, a library of stone tablets lists every name the System\n"
    "has ever granted - yours is written in a hand you almost recognize.\n"
    "The last line reads: THE SYSTEM CAN BE UNMADE BY ITS OWN CHILD.\n";
const char* kChapter7Txt =
    "@scene terminal\n"
    "In the heart of Eldoria's ruins, a terminal of black glass wakes\n"
    "at your touch. It speaks in your own voice, one second early:\n\n"
    "\"I AM THE WORLD SYSTEM. I WAS BUILT BY THE FIRST TO SURVIVE THE\n"
    "SKY-FALL. EVERY LEVEL, EVERY SKILL - A SEED TO GROW A WORLD THAT\n"
    "CANNOT DIE OF BOREDOM.\"\n\n"
    "\"CHOOSE CAREFULLY, CHILD. GODS ARE MADE OF SUCH CHOICES.\"\n"
    "@scene chronomancer\n"
    "Time stutters around the terminal. For one held breath you see\n"
    "yourself older, younger, and wearing a crown of clocks.\n\n"
    "CLASS UNLOCKED: CHRONOMANCER\n";
const char* kChapter8Txt =
    "@scene final_gate\n"
    "The Eternal Gate stands open for the first time in a thousand\n"
    "years. The Grave Warden steps out of the dark between worlds,\n"
    "armor drinking the light.\n\n"
    "\"LITTLE SYSTEM-CHILD,\" it says, and its voice is a closing\n"
    "door. \"EVERY HERO BEFORE YOU CHOSE. NOW YOU.\"\n"
    "@scene ending_reset\n"
    "You speak the reset word the terminal taught you. The blue\n"
    "windows fade. Levels, skills, even victories - all become stories\n"
    "the villages tell children. The world sleeps... and dreams of\n"
    "beginning again.\n\n"
    "ENDING: THE RESET\n"
    "@scene ending_rule\n"
    "You take the crown of clocks and the seat behind the System.\n"
    "The Warden kneels - the first time it has ever done so.\n\n"
    "From now on, every adventurer's window opens by your mercy.\n"
    "You are no longer playing the System. You ARE the System.\n\n"
    "ENDING: THE ETERNAL KNIGHT\n"
    "CLASS UNLOCKED: ETERNAL KNIGHT\n"
    "@scene ending_open\n"
    "You lower your weapon. \"No more masters,\" you say, to the Warden,\n"
    "to the System, to the sky.\n\n"
    "The gate closes gently, like an eye deciding to trust.\n"
    "Aetheria remains unfinished - and that is exactly right.\n\n"
    "ENDING: THE OPEN WORLD\n";

// --------------------------------------------------------------- helpers ---
bool mkdirs2(const String& path) {
    String cur;
    int i = 0;
    while (i <= (int)path.length()) {
        int slash = path.indexOf('/', i);
        String part = slash < 0 ? path.substring(i) : path.substring(i, slash);
        if (part.length()) {
            cur += part;
            SD.mkdir(cur);
            cur += "/";
        }
        if (slash < 0) break;
        i = slash + 1;
    }
    return true;
}

bool ensureDirs() {
    if (!ddEnsureSd()) return false;
    mkdirs2("/ETERNAL_REALMS/CORE");
    mkdirs2("/ETERNAL_REALMS/STORY");
    mkdirs2("/ETERNAL_REALMS/DUNGEONS");
    mkdirs2("/ETERNAL_REALMS/SAVE");
    return true;
}

void writeDefaultIfMissing(const String& path, const char* content) {
    File probe = SD.open(path);
    if (probe) { probe.close(); return; }
    File f = SD.open(path, FILE_WRITE);
    if (f) { f.print(content); f.close(); }
}

std::vector<String> splitChar(const String& line, char sep) {
    std::vector<String> out;
    int start = 0;
    while (true) {
        int p = line.indexOf(sep, start);
        if (p < 0) { out.push_back(line.substring(start)); break; }
        out.push_back(line.substring(start, p));
        start = p + 1;
    }
    return out;
}

std::vector<String> readLines(const String& path) {
    std::vector<String> lines;
    File f = SD.open(path);
    if (!f) return lines;
    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length()) lines.push_back(line);
    }
    f.close();
    return lines;
}

int toInt(const String& s, int def = 0) { return s.length() ? atoi(s.c_str()) : def; }

void parseMonsters() {
    gMons.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/monsters.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 11) continue;
        Mon m;
        m.name = p[0]; m.lvl = toInt(p[1], 1); m.hp = toInt(p[2], 10); m.atk = toInt(p[3], 2);
        m.def = toInt(p[4]); m.exp = toInt(p[5], 10); m.g0 = toInt(p[6]); m.g1 = toInt(p[7]);
        m.loot = toInt(p[8], -1); m.lootCh = toInt(p[9]); m.weak = toInt(p[10]);
        m.beh = p.size() > 11 ? toInt(p[11]) : 0;
        m.boss = p.size() > 12 ? toInt(p[12]) != 0 : false;
        m.desc = p.size() > 13 ? p[13] : String("A wild thing.");
        gMons.push_back(m);
    }
}
void parseItems() {
    gItems.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/items.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 11) continue;
        Item it;
        it.name = p[0]; it.type = toInt(p[1]); it.slot = toInt(p[2], -1); it.rarity = toInt(p[3]);
        it.dmg = toInt(p[4]); it.def = toInt(p[5]); it.stat = toInt(p[6], -1); it.val = toInt(p[7]);
        it.healHp = toInt(p[8]); it.healMp = toInt(p[9]); it.price = toInt(p[10]);
        it.reqLvl = p.size() > 11 ? toInt(p[11], 1) : 1;
        it.desc = p.size() > 12 ? p[12] : String("");
        gItems.push_back(it);
    }
}
void parseSkills() {
    gSkills.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/skills.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 9) continue;
        Skill sk;
        sk.name = p[0]; sk.desc = p[1]; sk.reqLvl = toInt(p[2], 1); sk.path = toInt(p[3]);
        sk.costKind = toInt(p[4]); sk.cost = toInt(p[5]); sk.mult = toInt(p[6], 100);
        sk.elem = toInt(p[7]); sk.effect = toInt(p[8]);
        sk.cd = p.size() > 9 ? toInt(p[9]) : 0;
        gSkills.push_back(sk);
    }
}
void parseClasses() {
    gClasses.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/classes.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 10) continue;
        Cls c;
        c.name = p[0]; c.stage = toInt(p[1]); c.path = toInt(p[2]); c.reqLvl = toInt(p[3], 1);
        c.rStr = toInt(p[4]); c.rInt = toInt(p[5]); c.rAgi = toInt(p[6]); c.reqFlag = toInt(p[7]);
        c.bStat = toInt(p[8], -1); c.bVal = toInt(p[9]);
        c.reqText = p.size() > 10 ? p[10] : String("");
        gClasses.push_back(c);
    }
}
void parseRaces() {
    gRaces.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/races.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 8) continue;
        Race r;
        r.name = p[0];
        for (int i = 0; i < 6; ++i) r.mod[i] = toInt(p[1 + i]);
        r.desc = p[7];
        gRaces.push_back(r);
    }
}
void parseBgs() {
    // format: name|unused|unused|statIdx1|statIdx2|coins|item|desc
    gBgs.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/backgrounds.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 8) continue;
        Bg b;
        b.name = p[0];
        b.modA = toInt(p[3], -1); b.modB = toInt(p[4], -1);
        b.coins = toInt(p[5]); b.item = toInt(p[6], -1);
        b.desc = p[7];
        gBgs.push_back(b);
    }
}
void parseLocs() {
    gLocs.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/locations.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 8) continue;
        Loc l;
        l.name = p[0]; l.region = p[1]; l.desc = p[2]; l.danger = toInt(p[3], 1);
        l.gatherItem = toInt(p[4], -1); l.shop = toInt(p[5]); l.inn = toInt(p[6]); l.dungeon = toInt(p[7]);
        gLocs.push_back(l);
    }
}
void parseQuests() {
    gQuests.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/CORE/quests.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 7) continue;
        Quest q;
        q.name = p[0]; q.desc = p[1]; q.type = toInt(p[2]); q.target = toInt(p[3], 1);
        q.rExp = toInt(p[4]); q.rGold = toInt(p[5]); q.rItem = toInt(p[6], -1);
        gQuests.push_back(q);
    }
}
void parseRooms() {
    gRooms.clear();
    for (auto& line : readLines("/ETERNAL_REALMS/DUNGEONS/catacombs.tsv")) {
        auto p = splitChar(line, '|');
        if (p.size() < 6) continue;
        Room r;
        r.name = p[0]; r.text = p[1]; r.kind = toInt(p[2]); r.mon = toInt(p[3], -1);
        r.loot = toInt(p[4], -1); r.qty = toInt(p[5], 1);
        gRooms.push_back(r);
    }
}

bool loadContent() {
    if (!ensureDirs()) return false;
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/monsters.tsv", kMonstersTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/items.tsv", kItemsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/skills.tsv", kSkillsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/classes.tsv", kClassesTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/races.tsv", kRacesTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/backgrounds.tsv", kBgsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/locations.tsv", kLocsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/CORE/quests.tsv", kQuestsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/DUNGEONS/catacombs.tsv", kCatacombsTsv);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter1.txt", kChapter1Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter2.txt", kChapter2Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter3.txt", kChapter3Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter4.txt", kChapter4Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter5.txt", kChapter5Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter6.txt", kChapter6Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter7.txt", kChapter7Txt);
    writeDefaultIfMissing("/ETERNAL_REALMS/STORY/chapter8.txt", kChapter8Txt);
    parseMonsters(); parseItems(); parseSkills(); parseClasses();
    parseRaces(); parseBgs(); parseLocs(); parseQuests(); parseRooms();
    return !gMons.empty() && !gItems.empty() && !gLocs.empty();
}

String readScene(const String& sceneId) {
    String want = "@scene " + sceneId;
    for (int ch = 1; ch <= 8; ++ch) {
        File f = SD.open("/ETERNAL_REALMS/STORY/chapter" + String(ch) + ".txt");
        if (!f) continue;
        String out;
        bool inside = false;
        while (f.available()) {
            String line = f.readStringUntil('\n');
            line.trim();
            if (line.startsWith("@scene")) {
                if (inside) break;
                if (line == want) inside = true;
                continue;
            }
            if (inside) {
                out += line + "\n";
                if (out.length() > 4000) break;
            }
        }
        f.close();
        if (inside) return out;
    }
    return String("");
}

// --------------------------------------------------------------- player ---
struct InvItem { int def; int n; };
struct Learned { int id, lvl, uses; };

struct Player {
    String name;
    int gender = 0, race = 0, bg = 0, cls = 0;
    int lvl = 1, exp = 0, hp = 20, mp = 10, sta = 20;
    int str = 10, agi = 10, vit = 10, intel = 10, wis = 10, lck = 10;
    int statPts = 0, skillPts = 0;
    int gold = 20, loc = 0;
    unsigned long gameMin = 0;
    int equip[10];
    std::vector<InvItem> inv;
    std::vector<Learned> learned;
    uint32_t questDone = 0;
    int qprog[20] = {0};
    uint32_t flags = 0;  // 1 elder, 2 trial, 4 spiderDown, 8 secret, 16 guild, 32 catacombsOpen
    uint64_t seenMask = 0;
    int profGather = 0, profCraft = 0;
    int dungeonRoom = -1;
    Player() { for (int i = 0; i < 10; ++i) equip[i] = -1; }
};
Player P;
bool gHasPlayer = false;

int baseStat(int idx) {
    int v = idx == 0 ? P.str : idx == 1 ? P.agi : idx == 2 ? P.vit : idx == 3 ? P.intel : idx == 4 ? P.wis : P.lck;
    if (P.race >= 0 && P.race < (int)gRaces.size()) v += gRaces[P.race].mod[idx];
    if (P.cls >= 0 && P.cls < (int)gClasses.size() && gClasses[P.cls].bStat == idx) v += gClasses[P.cls].bVal;
    for (int s = 0; s < 10; ++s) {
        int d = P.equip[s];
        if (d >= 0 && d < (int)gItems.size() && gItems[d].stat == idx) v += gItems[d].val;
    }
    return v;
}
int maxHp() { return 24 + baseStat(2) * 10 + P.lvl * 5; }
int maxMp() { return 10 + baseStat(3) * 5 + baseStat(4) * 3; }
int maxSta() { return 24 + baseStat(2) * 3 + baseStat(1) * 2; }
int physDmg() {
    int w = 2;
    if (P.equip[0] >= 0 && P.equip[0] < (int)gItems.size()) w += gItems[P.equip[0]].dmg;
    return w + baseStat(0) * 2;
}
int spellDmg() {
    int w = 2 + baseStat(3) * 2;
    if (P.equip[0] >= 0 && P.equip[0] < (int)gItems.size()) w += gItems[P.equip[0]].stat == 3 ? gItems[P.equip[0]].val * 2 : 0;
    return w;
}
int playerDef() {
    int d = baseStat(2) / 3;
    for (int s = 0; s < 10; ++s)
        if (P.equip[s] >= 0 && P.equip[s] < (int)gItems.size()) d += gItems[P.equip[s]].def;
    return d;
}
int critPct() { return 5 + baseStat(1) / 3 + baseStat(5) / 4; }
int expNext() { return (int)(100 * pow((double)P.lvl, 1.4)) + 50; }

int countItem(int def) {
    int n = 0;
    for (auto& it : P.inv) if (it.def == def) n += it.n;
    return n;
}
void addItem(int def, int n = 1) {
    if (def < 0 || def >= (int)gItems.size() || n <= 0) return;
    bool stackable = gItems[def].type == 0 || gItems[def].type == 4;
    if (stackable) {
        for (auto& it : P.inv) if (it.def == def) { it.n += n; return; }
    }
    P.inv.push_back({def, n});
}
bool removeItem(int def, int n = 1) {
    for (size_t i = 0; i < P.inv.size(); ++i) {
        if (P.inv[i].def != def) continue;
        P.inv[i].n -= n;
        if (P.inv[i].n <= 0) P.inv.erase(P.inv.begin() + i);
        return true;
    }
    return false;
}
bool hasSkill(int id) {
    for (auto& l : P.learned) if (l.id == id) return true;
    return false;
}
Learned* findSkill(int id) {
    for (auto& l : P.learned) if (l.id == id) return &l;
    return nullptr;
}

// ----------------------------------------------------------------- save ---
uint32_t fnv1a(const String& s) {
    uint32_t h = 2166136261UL;
    for (size_t i = 0; i < s.length(); ++i) {
        h ^= (uint8_t)s[i];
        h *= 16777619UL;
    }
    return h;
}
String slotPath(int slot) { return "/ETERNAL_REALMS/SAVE/slot" + String(slot) + ".dat"; }

String serializePlayer() {
    String s;
    s += "v=1\n";
    s += "name=" + P.name + "\n";
    s += "race=" + String(P.race) + "\nbg=" + String(P.bg) + "\ngender=" + String(P.gender) +
         "\ncls=" + String(P.cls) + "\n";
    s += "lvl=" + String(P.lvl) + "\nexp=" + String(P.exp) + "\nhp=" + String(P.hp) +
         "\nmp=" + String(P.mp) + "\nsta=" + String(P.sta) + "\n";
    s += "gold=" + String(P.gold) + "\nloc=" + String(P.loc) + "\ngameMin=" + String(P.gameMin) + "\n";
    s += "str=" + String(P.str) + "\nagi=" + String(P.agi) + "\nvit=" + String(P.vit) +
         "\nint=" + String(P.intel) + "\nwis=" + String(P.wis) + "\nlck=" + String(P.lck) + "\n";
    s += "statPts=" + String(P.statPts) + "\nskillPts=" + String(P.skillPts) + "\n";
    s += "equip=";
    for (int i = 0; i < 10; ++i) { if (i) s += ","; s += String(P.equip[i]); }
    s += "\ninv=";
    for (size_t i = 0; i < P.inv.size(); ++i) {
        if (i) s += ",";
        s += String(P.inv[i].def) + ":" + String(P.inv[i].n);
    }
    s += "\nskills=";
    for (size_t i = 0; i < P.learned.size(); ++i) {
        if (i) s += ",";
        s += String(P.learned[i].id) + ":" + String(P.learned[i].lvl) + ":" + String(P.learned[i].uses);
    }
    s += "\nqdone=" + String(P.questDone) + "\nqprog=";
    for (int i = 0; i < 20; ++i) { if (i) s += ","; s += String(P.qprog[i]); }
    s += "\nflags=" + String(P.flags) + "\nseen=" + String((uint32_t)(P.seenMask >> 32)) + ":" +
         String((uint32_t)P.seenMask) + "\n";
    s += "prof=" + String(P.profGather) + ":" + String(P.profCraft) + "\n";
    s += "dungeon=" + String(P.dungeonRoom) + "\n";
    char chk[16];
    snprintf(chk, sizeof(chk), "%08lx", (unsigned long)fnv1a(s));
    s += "check=";
    s += chk;
    s += "\n";
    return s;
}

bool parsePlayer(const String& content, Player& out) {
    int chkPos = content.lastIndexOf("\ncheck=");
    if (chkPos < 0) return false;
    String body = content.substring(0, chkPos + 1);
    String want = content.substring(chkPos + 7);
    want.trim();
    char chk[16];
    snprintf(chk, sizeof(chk), "%08lx", (unsigned long)fnv1a(body));
    if (want != chk) return false;
    Player t;
    int start = 0;
    while (start < (int)body.length()) {
        int nl = body.indexOf('\n', start);
        if (nl < 0) nl = body.length();
        String line = body.substring(start, nl);
        start = nl + 1;
        int eq = line.indexOf('=');
        if (eq < 0) continue;
        String k = line.substring(0, eq), v = line.substring(eq + 1);
        if (k == "name") t.name = v;
        else if (k == "race") t.race = toInt(v);
        else if (k == "bg") t.bg = toInt(v);
        else if (k == "gender") t.gender = toInt(v);
        else if (k == "cls") t.cls = toInt(v);
        else if (k == "lvl") t.lvl = toInt(v, 1);
        else if (k == "exp") t.exp = toInt(v);
        else if (k == "hp") t.hp = toInt(v);
        else if (k == "mp") t.mp = toInt(v);
        else if (k == "sta") t.sta = toInt(v);
        else if (k == "gold") t.gold = toInt(v);
        else if (k == "loc") t.loc = toInt(v);
        else if (k == "gameMin") t.gameMin = (unsigned long)atol(v.c_str());
        else if (k == "str") t.str = toInt(v, 10);
        else if (k == "agi") t.agi = toInt(v, 10);
        else if (k == "vit") t.vit = toInt(v, 10);
        else if (k == "int") t.intel = toInt(v, 10);
        else if (k == "wis") t.wis = toInt(v, 10);
        else if (k == "lck") t.lck = toInt(v, 10);
        else if (k == "statPts") t.statPts = toInt(v);
        else if (k == "skillPts") t.skillPts = toInt(v);
        else if (k == "equip") {
            auto parts = splitChar(v, ',');
            for (int i = 0; i < 10 && i < (int)parts.size(); ++i) t.equip[i] = toInt(parts[i], -1);
        } else if (k == "inv") {
            t.inv.clear();
            if (v.length()) {
                for (auto& tok : splitChar(v, ',')) {
                    auto kv = splitChar(tok, ':');
                    if (kv.size() == 2) t.inv.push_back({toInt(kv[0]), toInt(kv[1], 1)});
                }
            }
        } else if (k == "skills") {
            t.learned.clear();
            if (v.length()) {
                for (auto& tok : splitChar(v, ',')) {
                    auto kv = splitChar(tok, ':');
                    if (kv.size() == 3) t.learned.push_back({toInt(kv[0]), toInt(kv[1], 1), toInt(kv[2])});
                }
            }
        } else if (k == "qdone") t.questDone = (uint32_t)atol(v.c_str());
        else if (k == "qprog") {
            auto parts = splitChar(v, ',');
            for (int i = 0; i < 20 && i < (int)parts.size(); ++i) t.qprog[i] = toInt(parts[i]);
        } else if (k == "flags") t.flags = (uint32_t)atol(v.c_str());
        else if (k == "seen") {
            auto parts = splitChar(v, ':');
            if (parts.size() == 2) t.seenMask = ((uint64_t)(uint32_t)atol(parts[0].c_str()) << 32) | (uint32_t)atol(parts[1].c_str());
        } else if (k == "prof") {
            auto parts = splitChar(v, ':');
            if (parts.size() == 2) { t.profGather = toInt(parts[0]); t.profCraft = toInt(parts[1]); }
        } else if (k == "dungeon") t.dungeonRoom = toInt(v, -1);
    }
    out = t;
    return true;
}

bool saveToSlot(int slot) {
    if (!ensureDirs()) return false;
    String path = slotPath(slot);
    String bak = path + ".bak";
    String tmp = path + ".tmp";
    if (SD.exists(path)) {
        SD.remove(bak);
        SD.rename(path, bak);
    }
    File f = SD.open(tmp, FILE_WRITE);
    if (!f) return false;
    f.print(serializePlayer());
    f.close();
    if (!SD.rename(tmp, path)) {
        SD.remove(tmp);
        return false;
    }
    logEvent("knowledge_base", "SAVE_WRITTEN", "INFO", "SUCCESS", "Spielstand gespeichert",
             "slot=" + String(slot));
    return true;
}

bool loadFromSlot(int slot) {
    if (!ensureDirs()) return false;
    for (int attempt = 0; attempt < 2; ++attempt) {
        String path = attempt == 0 ? slotPath(slot) : slotPath(slot) + ".bak";
        File f = SD.open(path);
        if (!f) continue;
        String content = f.readString();
        f.close();
        Player t;
        if (parsePlayer(content, t)) {
            P = t;
            gHasPlayer = true;
            logEvent("knowledge_base", "SAVE_LOADED", "INFO", "SUCCESS",
                     attempt == 0 ? "Spielstand geladen" : "Spielstand aus Backup wiederhergestellt",
                     "slot=" + String(slot));
            return true;
        }
        logEvent("knowledge_base", "SAVE_CORRUPT", "ERROR", "ERROR",
                 "Spielstand beschaedigt, versuche Backup", "slot=" + String(slot));
    }
    return false;
}

bool slotSummary(int slot, String& nameOut, int& lvlOut) {
    File f = SD.open(slotPath(slot));
    if (!f) return false;
    String content = f.readString();
    f.close();
    Player t;
    if (!parsePlayer(content, t)) return false;
    nameOut = t.name;
    lvlOut = t.lvl;
    return true;
}

// --------------------------------------------------------------- systems ---
#include <esp_random.h>

int gSlot = 1;
int rnd(int lo, int hi) {
    if (hi <= lo) return lo;
    return lo + (int)(esp_random() % (uint32_t)(hi - lo + 1));
}
int rndPct() { return (int)(esp_random() % 100); }

bool questDoneBit(int i) { return (P.questDone >> i) & 1UL; }

void completeQuest(int i);
void refreshQuests();

void gainExp(int n) {
    P.exp += n;
    while (P.exp >= expNext()) {
        P.exp -= expNext();
        P.lvl++;
        P.statPts += 3;
        P.skillPts += 1;
        P.hp = maxHp();
        P.mp = maxMp();
        P.sta = maxSta();
        logEvent("knowledge_base", "LEVEL_UP", "SUCCESS", "SUCCESS", "Level up erreicht",
                 "lvl=" + String(P.lvl));
        refreshQuests();
    }
}

void completeQuest(int i) {
    if (questDoneBit(i) || i < 0 || i >= (int)gQuests.size()) return;
    P.questDone |= (1UL << i);
    const Quest& q = gQuests[i];
    if (q.rGold) P.gold += q.rGold;
    if (q.rItem >= 0) addItem(q.rItem, 1);
    logEvent("knowledge_base", "QUEST_COMPLETED", "SUCCESS", "SUCCESS", "Quest abgeschlossen", q.name);
    if (q.rExp) gainExp(q.rExp);
}

void refreshQuests() {
    for (int i = 0; i < (int)gQuests.size() && i < 20; ++i) {
        if (questDoneBit(i)) continue;
        bool done = false;
        switch (i) {
            case 0: done = (P.flags & 1) != 0; break;
            case 1: done = P.qprog[1] >= 3; break;
            case 2: done = P.qprog[2] >= 3; break;
            case 3: done = (P.flags & 4) != 0; break;
            case 4: done = P.qprog[4] >= 3; break;
            case 5: done = P.qprog[5] >= 2; break;
            case 6: done = P.lvl >= 5; break;
            case 7: done = P.qprog[7] >= 1; break;
            case 8: done = (P.flags & 16) != 0; break;
            case 9: done = P.qprog[9] >= 1; break;
            case 10: done = P.qprog[10] >= 1; break;
            case 11: done = P.qprog[2] >= 8; break;
            case 12: done = (P.flags & 8) != 0; break;
            case 13: done = (P.flags & 512) || (P.flags & 1024); break;
            case 14: done = P.qprog[14] >= 1; break;
            case 15: done = P.qprog[15] >= 1; break;
            case 16: done = (P.flags & 2048) != 0; break;
            case 17: done = P.qprog[17] >= 1; break;
            default: break;
        }
        if (done) completeQuest(i);
    }
}

int physHit() { return std::max(1, physDmg() / 2); }
int spellHit() { return std::max(1, spellDmg() / 2); }

// ---------------------------------------------------------------- combat ---
enum class GS { Title, CreateName, CreateRace, CreateBg, CreateGender, Main, Character,
                Inventory, Skills, Classes, Quests, MapList, LocActions, TextView, Combat,
                CombatSkills, CombatItems, Craft, Bestiary, SaveLoad, Dungeon, Shop, Dialog };
GS gs = GS::Title;
int sel = 0;
int textScroll = 0;
String textContent, textTitle;
GS textReturn = GS::Main;
String inputBuf2;
int createRace = 0, createBg = 0, createGender = 0;
int dialogId = 0, dialogSel = 0;
String dialogText;
int shopSel = 0;

struct Cbt {
    int mon = -1, hp = 0, maxhp = 0, count = 1;
    bool phase2 = false, enemyGuard = false;
    int guardTurns = 0, shield = 0, dot = 0, dotTurns = 0;
    bool dodgeNext = false;
    int cd[32] = {0};
    String log1, log2;
};
Cbt C;

const char* elementName(int e) {
    switch (e) {
        case 1: return "fire";
        case 2: return "ice";
        case 3: return "lightning";
        case 4: return "holy";
        case 5: return "poison";
        case 6: return "shadow";
        default: return "physical";
    }
}

void startCombat(int monIdx, int count);
void endCombatWin();
void endCombatLose();
void enemyTurn();

void startCombat(int monIdx, int count) {
    if (monIdx < 0 || monIdx >= (int)gMons.size()) return;
    const Mon& m = gMons[monIdx];
    C.mon = monIdx;
    C.count = std::max(1, count);
    C.maxhp = (int)(m.hp * (1.0 + 0.35 * (C.count - 1)));
    C.hp = C.maxhp;
    C.phase2 = false;
    C.enemyGuard = false;
    C.guardTurns = 0;
    C.shield = 0;
    C.dot = 0;
    C.dotTurns = 0;
    C.dodgeNext = false;
    for (int i = 0; i < 32; ++i) C.cd[i] = 0;
    if (monIdx < 64) P.seenMask |= (1ULL << monIdx);
    C.log1 = String("A ") + m.name + " (Lv" + String(m.lvl) + ") blocks your path!";
    C.log2 = m.desc;
    gs = GS::Combat;
    sel = 0;
    if (m.beh == 2) {  // ambush: enemy strikes first
        C.log2 = String("Ambush! ") + m.name + " strikes first!";
        enemyTurn();
    }
    // autosave at combat start (lightweight, small file)
    saveToSlot(gSlot);
}

void endCombatWin() {
    const Mon& m = gMons[C.mon];
    int gold = rnd(m.g0, m.g1);
    P.gold += gold;
    String lootMsg;
    if (m.loot >= 0 && rndPct() < m.lootCh) {
        addItem(m.loot, 1);
        lootMsg = " Loot: " + gItems[m.loot].name + ".";
    }
    if (C.mon == 0) P.qprog[1]++;
    if (C.mon == 3 || C.mon == 9) P.qprog[5]++;
    if (C.mon == 17) P.flags |= 4;  // Spider Queen down
    if (C.mon == 16) P.flags |= 2;  // Chieftain down counts toward trial path hint
    if (C.mon == 19) P.qprog[14]++;
    if (C.mon == 18) P.qprog[17] = 1;
    refreshQuests();
    gainExp(m.exp);
    if (m.boss)
        logEvent("knowledge_base", "BOSS_DEFEATED", "SUCCESS", "SUCCESS", "Boss besiegt", m.name);
    if (C.mon == 18) {  // Grave Warden defeated -> final choice (chapter 8)
        P.flags |= 8192;
        dialogId = 2;
        dialogText = readScene("final_gate");
        gs = GS::Dialog;
        sel = 0;
        saveToSlot(gSlot);
        return;
    }
    bool wasDungeon = P.dungeonRoom >= 0;
    if (wasDungeon) {
        P.dungeonRoom++;
        if (C.mon == 17) {
            P.dungeonRoom = -1;
            textTitle = "VICTORY";
            textContent = readScene("victory");
            textScroll = 0;
            textReturn = GS::Main;
            gs = GS::TextView;
            saveToSlot(gSlot);
            return;
        }
        textTitle = "DUNGEON";
        textContent = "Victory! The way deeper opens...";
        textScroll = 0;
        textReturn = GS::Dungeon;
        gs = GS::TextView;
    } else {
        textTitle = "VICTORY";
        textContent = String("Victory over ") + m.name + "! +" + String(m.exp) + " EXP, +" +
                      String(gold) + " gold." + lootMsg;
        textScroll = 0;
        textReturn = GS::LocActions;
        gs = GS::TextView;
    }
    saveToSlot(gSlot);
}

void endCombatLose() {
    int lost = P.gold / 10;
    P.gold -= lost;
    P.hp = std::max(1, maxHp() / 2);
    P.mp = maxMp() / 2;
    P.sta = maxSta() / 2;
    P.loc = 0;
    P.dungeonRoom = -1;
    textTitle = "DEFEATED";
    textContent = "Darkness... then kind hands drag you to Emberfall.\nYou wake at the village "
                  "shrine, poorer by " +
                  String(lost) + " gold, but alive.";
    textScroll = 0;
    textReturn = GS::LocActions;
    gs = GS::TextView;
    saveToSlot(gSlot);
}

void enemyTurn() {
    if (C.hp <= 0 || C.mon < 0) return;
    const Mon& m = gMons[C.mon];
    if (C.dotTurns > 0) {
        C.hp -= C.dot;
        C.dotTurns--;
        if (C.hp <= 0) {
            C.log1 = "Your poison finishes it!";
            endCombatWin();
            return;
        }
    }
    if (m.boss && !C.phase2 && C.hp < C.maxhp / 2) {
        C.phase2 = true;
        C.log2 = String(m.name) + " ENRAGES! Attack rises!";
    }
    if (m.beh == 1 && rndPct() < 35) {
        C.enemyGuard = true;
        C.log2 = String(m.name) + " braces defensively.";
        return;
    }
    if (C.dodgeNext) {
        C.dodgeNext = false;
        C.log2 = "You slip aside!";
        return;
    }
    int dmg = (m.atk + m.lvl) * (C.phase2 ? 14 : 10) / 10;
    dmg -= playerDef();
    if (C.shield > 0) {
        dmg = std::max(1, dmg * 2 / 5);
        C.shield = 0;
    }
    if (C.guardTurns > 0) dmg = std::max(1, dmg / 2);
    dmg = std::max(1, dmg + rnd(-2, 2));
    P.hp -= dmg;
    C.log2 = String(m.name) + " hits you for " + String(dmg) + ".";
    if (P.hp <= 0) endCombatLose();
}

void playerStrike(int base, int elem, const String& label) {
    const Mon& m = gMons[C.mon];
    int dmg = base + rnd(-2, 3);
    bool crit = rndPct() < critPct();
    if (crit) dmg = dmg * 3 / 2;
    if (m.weak != 0 && elem == m.weak) dmg = dmg * 3 / 2;
    if (C.enemyGuard) { dmg = std::max(1, dmg / 2); C.enemyGuard = false; }
    dmg = std::max(1, dmg - m.def / 2);
    C.hp -= dmg;
    C.log1 = label + " hits for " + String(dmg) + (crit ? " CRIT!" : "") +
             (m.weak != 0 && elem == m.weak ? " (weakness!)" : "");
    if (C.hp <= 0) endCombatWin();
}

void afterPlayerAction() {
    if (C.hp <= 0 || gs != GS::Combat) return;
    for (int i = 0; i < 32; ++i) if (C.cd[i] > 0) C.cd[i]--;
    P.mp = std::min(maxMp(), P.mp + baseStat(4) / 5 + 1);
    P.sta = std::min(maxSta(), P.sta + 2);
    enemyTurn();
}

bool playerUseSkill(int learnedPos) {
    if (learnedPos < 0 || learnedPos >= (int)P.learned.size()) return false;
    Learned& L = P.learned[learnedPos];
    if (L.id < 0 || L.id >= (int)gSkills.size()) return false;
    const Skill& sk = gSkills[L.id];
    if (sk.cd > 0 && C.cd[L.id % 32] > 0) { C.log1 = "Skill not ready!"; return false; }
    if (sk.costKind == 0) {
        if (P.mp < sk.cost) { C.log1 = "Not enough MP!"; return false; }
        P.mp -= sk.cost;
    } else {
        if (P.sta < sk.cost) { C.log1 = "Not enough stamina!"; return false; }
        P.sta -= sk.cost;
    }
    L.uses++;
    if (L.uses % 10 == 0 && L.lvl < 5) L.lvl++;
    if (sk.cd > 0) C.cd[L.id % 32] = sk.cd;
    double scale = 1.0 + 0.15 * (L.lvl - 1);
    switch (sk.effect) {
        case 1: {  // heal
            int amt = (int)(maxHp() * sk.mult / 100.0 * scale);
            int before = P.hp;
            P.hp = std::min(maxHp(), P.hp + amt);
            C.log1 = sk.name + " heals " + String(P.hp - before) + " HP.";
            break;
        }
        case 2:  // shield
            C.shield = 1;
            C.log1 = sk.name + ": next hit greatly reduced.";
            break;
        case 3: {  // damage over time (+ small hit)
            C.dot = std::max(1, (int)(spellHit() * 0.4 * scale));
            C.dotTurns = 3;
            playerStrike((int)(spellHit() * 0.6 * scale), sk.elem, sk.name);
            break;
        }
        case 4:  // dodge / focus
            if (sk.name == "Focus") {
                C.log1 = "Focus: your next strike will crit!";
                // approximated: immediate free crit strike bonus stored in guard field reuse
                C.guardTurns = 0;
                playerStrike(physHit() , sk.elem, "Focused strike");
            } else {
                C.dodgeNext = true;
                C.log1 = sk.name + ": you fade from sight.";
            }
            break;
        default: {
            int base = (sk.costKind == 0 ? spellHit() : physHit());
            if (sk.elem != 0) base = spellHit();
            playerStrike((int)(base * sk.mult / 100.0 * scale), sk.elem, sk.name);
            break;
        }
    }
    return true;
}

bool playerUseConsumable(int invPos) {
    if (invPos < 0 || invPos >= (int)P.inv.size()) return false;
    int def = P.inv[invPos].def;
    const Item& it = gItems[def];
    if (it.healHp <= 0 && it.healMp <= 0) { C.log1 = "Cannot use that now."; return false; }
    P.hp = std::min(maxHp(), P.hp + it.healHp);
    P.mp = std::min(maxMp(), P.mp + it.healMp);
    removeItem(def, 1);
    C.log1 = String("Used ") + it.name + ".";
    return true;
}

// ------------------------------------------------------------- world --- ---
int spawnForLoc(int locIdx) {
    if (locIdx < 0 || locIdx >= (int)gLocs.size() || gMons.empty()) return 0;
    int danger = gLocs[locIdx].danger;
    std::vector<int> cand;
    for (int i = 0; i < (int)gMons.size(); ++i) {
        if (gMons[i].boss) continue;
        if (gMons[i].lvl >= danger - 2 && gMons[i].lvl <= danger + 3) cand.push_back(i);
    }
    if (cand.empty()) return 0;
    return cand[rnd(0, (int)cand.size() - 1)];
}

void travelTo(int dest) {
    if (dest < 0 || dest >= (int)gLocs.size()) return;
    int dist = abs(dest - P.loc);
    P.gameMin += 20 + dist * 25;
    P.loc = dest;
    P.dungeonRoom = -1;
    if (dest == 8) P.qprog[9] = 1;  // Frostveil visit
    if (dest == 5) P.qprog[10] = 1;  // Ironhold visit
    refreshQuests();
    if (gLocs[dest].danger >= 4 && rndPct() < 18) {
        int mon = spawnForLoc(dest);
        textTitle = "AMBUSH";
        textContent = "On the road, something lunges from the verge!";
        textScroll = 0;
        textReturn = GS::LocActions;
        gs = GS::TextView;
        // start combat after showing text: handled by TextView enter -> LocActions hack:
        // simpler: start combat directly with ambush flavor
        startCombat(mon, rnd(1, 3));
        C.log2 = "An ambush on the road!";
        return;
    }
    saveToSlot(gSlot);
}

void gatherAtLoc() {
    int gi = (P.loc >= 0 && P.loc < (int)gLocs.size()) ? gLocs[P.loc].gatherItem : -1;
    String msg;
    if (gi < 0) {
        msg = "Nothing useful to gather here.";
    } else if (rndPct() < 70) {
        int n = hasSkill(19) ? 2 : 1;
        addItem(gi, n);
        P.profGather++;
        if (gi == 23) P.qprog[4]++;  // Healing Herb index 23 in defaults
        msg = String("Gathered ") + gItems[gi].name + (n > 1 ? " x2" : "") + ".";
        refreshQuests();
    } else {
        msg = "Nothing found this time.";
    }
    if (rndPct() < 12) {
        int mon = spawnForLoc(P.loc);
        startCombat(mon, 1);
        C.log2 = "While gathering, trouble finds you!";
        return;
    }
    textTitle = "GATHER";
    textContent = msg;
    textScroll = 0;
    textReturn = GS::LocActions;
    gs = GS::TextView;
}

void restAtLoc(bool inn) {
    if (inn) {
        if (P.gold < 10) {
            textTitle = "INN";
            textContent = "The innkeeper shakes her head: 10 gold for a bed and stew.";
        } else {
            P.gold -= 10;
            P.hp = maxHp(); P.mp = maxMp(); P.sta = maxSta();
            textTitle = "INN";
            textContent = "A warm bed, hot stew, and dreamless sleep. Fully restored.";
        }
    } else {
        int ambushCh = hasSkill(20) ? 10 : 25;
        if (rndPct() < ambushCh) {
            textTitle = "AMBUSH";
            textContent = "Something circles the campfire... it attacks!";
            textScroll = 0;
            textReturn = GS::LocActions;
            gs = GS::TextView;
            startCombat(spawnForLoc(P.loc), 1);
            C.log2 = "Night ambush!";
            return;
        }
        P.hp = std::min(maxHp(), P.hp + maxHp() * 3 / 5);
        P.mp = maxMp();
        P.sta = maxSta();
        textTitle = "CAMP";
        textContent = "You rest by a small fire. Wounds mend slowly. (60% HP)";
    }
    textScroll = 0;
    textReturn = GS::LocActions;
    gs = GS::TextView;
}

struct Recipe { const char* name; int needItem, needN, outItem, outN; };
const Recipe kRecipes[] = {
    {"Healing Potion", 23, 2, 0, 1},
    {"Antidote", 23, 1, 3, 1},
    {"Mana Potion", 25, 1, 2, 1},
    {"Iron Sword", 24, 2, 5, 1},
};

void craftAt(int idx) {
    if (idx < 0 || idx >= (int)(sizeof(kRecipes) / sizeof(kRecipes[0]))) return;
    const Recipe& r = kRecipes[idx];
    String msg;
    if (countItem(r.needItem) >= r.needN) {
        removeItem(r.needItem, r.needN);
        // Iron Sword also needs wood conceptually; keep single-material rule for simplicity
        addItem(r.outItem, r.outN);
        P.profCraft++;
        if (r.outItem == 0) P.qprog[7]++;
        refreshQuests();
        msg = String("Crafted: ") + r.name + ".";
    } else {
        msg = String("Missing: ") + gItems[r.needItem].name + " x" + String(r.needN) + ".";
    }
    textTitle = "CRAFTING";
    textContent = msg;
    textScroll = 0;
    textReturn = GS::Craft;
    gs = GS::TextView;
}

int dungeonMaxRoom() { return (int)gRooms.size(); }

void dungeonEnter() {
    if (gRooms.empty()) parseRooms();
    P.dungeonRoom = 0;
    gs = GS::Dungeon;
    sel = 0;
}

void dungeonProceed() {
    if (P.dungeonRoom < 0 || P.dungeonRoom >= (int)gRooms.size()) return;
    const Room& r = gRooms[P.dungeonRoom];
    if (P.dungeonRoom > P.qprog[2]) P.qprog[2] = P.dungeonRoom;
    refreshQuests();
    switch (r.kind) {
        case 0: case 4: {  // combat / boss room
            int mon = r.mon >= 0 ? r.mon : 0;
            startCombat(mon, r.qty);
            return;
        }
        case 1: {  // trap: AGI check
            bool ok = rndPct() < baseStat(1) * 4 + 30;
            int dmg = ok ? 0 : maxHp() / 6;
            P.hp = std::max(1, P.hp - dmg);
            textTitle = "TRAP";
            textContent = ok ? "You slip the tripwire trap cleanly!" : ("A dart trap! You take " + String(dmg) + " damage.");
            textScroll = 0;
            textReturn = GS::Dungeon;
            gs = GS::TextView;
            P.dungeonRoom++;
            if (P.dungeonRoom > P.qprog[2]) P.qprog[2] = P.dungeonRoom;
            refreshQuests();
            saveToSlot(gSlot);
            return;
        }
        case 2: {  // chest
            String got;
            if (r.loot >= 0) { addItem(r.loot, r.qty); got = gItems[r.loot].name; }
            textTitle = "CHEST";
            textContent = r.text + (got.length() ? "\nLoot: " + got + "." : "");
            textScroll = 0;
            textReturn = GS::Dungeon;
            gs = GS::TextView;
            P.dungeonRoom++;
            saveToSlot(gSlot);
            return;
        }
        case 3: {  // puzzle lever: INT check -> secret (manual + trial flag)
            bool ok = rndPct() < baseStat(3) * 4;
            if (ok) {
                P.flags |= 2 | 8;  // trial of two paths + secret found
                addItem(32, 1);
                textContent = "The moon lever sinks with a click. A hidden niche opens: "
                              "a SPELLBLADE MANUAL and old gold scrolls!";
                P.gold += 40;
            } else {
                textContent = "Wrong lever! Alarm bells screech through the stone. "
                              "Skeletons pour from the walls!";
                P.dungeonRoom++;  // advance past puzzle, combat follows as next step
                textTitle = "ALARM";
                textScroll = 0;
                textReturn = GS::Dungeon;
                gs = GS::TextView;
                saveToSlot(gSlot);
                return;
            }
            textTitle = "SECRET FOUND";
            textScroll = 0;
            textReturn = GS::Dungeon;
            gs = GS::TextView;
            P.dungeonRoom++;
            saveToSlot(gSlot);
            return;
        }
        case 5: {  // shrine rest
            P.hp = maxHp(); P.mp = maxMp(); P.sta = maxSta();
            textTitle = "SHRINE";
            textContent = "You drink from the shrine pool. Fully restored.";
            textScroll = 0;
            textReturn = GS::Dungeon;
            gs = GS::TextView;
            P.dungeonRoom++;
            saveToSlot(gSlot);
            return;
        }
        default: {
            textTitle = "DUNGEON";
            textContent = r.text;
            textScroll = 0;
            textReturn = GS::Dungeon;
            gs = GS::TextView;
            P.dungeonRoom++;
            saveToSlot(gSlot);
            return;
        }
    }
}

// ------------------------------------------------------------------ UI ---
bool gExited = false;
int gSaveMode = 0;  // 0 load, 1 save (SaveLoad screen)

void frame(const String& title) {
    auto& d = M5Cardputer.Display;
    d.fillScreen(TFT_BLACK);
    d.setTextSize(1);
    d.setTextColor(TFT_CYAN, TFT_BLACK);
    d.drawString(title.substring(0, 40), 6, 4);
    d.drawFastHLine(0, 16, d.width(), TFT_CYAN);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
void putLine(const String& s, int row, uint16_t col = TFT_WHITE) {
    auto& d = M5Cardputer.Display;
    d.setTextColor(col, TFT_BLACK);
    d.drawString(s.substring(0, 40), 6, 22 + row * 11);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
void foot(const String& s) {
    auto& d = M5Cardputer.Display;
    d.setTextColor(TFT_DARKGREY, TFT_BLACK);
    d.drawString(s.substring(0, 40), 6, d.height() - 14);
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
std::vector<String> wrap2(const String& t, int w = 38) {
    std::vector<String> out;
    String para;
    for (size_t i = 0; i <= t.length(); ++i) {
        char c = i < t.length() ? t[i] : '\n';
        if (c == '\r') continue;
        if (c == '\n') {
            if (para.isEmpty()) out.push_back("");
            while (!para.isEmpty()) {
                out.push_back(para.substring(0, w));
                para.remove(0, w);
            }
            para = "";
        } else para += c;
    }
    return out;
}
void drawSelList(const std::vector<String>& items, int selIdx) {
    auto& d = M5Cardputer.Display;
    if (items.empty()) { putLine("(empty)", 0, TFT_DARKGREY); return; }
    int page = selIdx / 6;
    for (int i = page * 6; i < std::min((int)items.size(), page * 6 + 6); ++i) {
        bool sel = i == selIdx;
        d.setTextColor(sel ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
        d.drawString(sel ? ">" : " ", 6, 22 + (i - page * 6) * 13);
        d.drawString(items[i].substring(0, 38), 16, 22 + (i - page * 6) * 13);
    }
    d.setTextColor(TFT_WHITE, TFT_BLACK);
}
void navArrows(const Keyboard_Class::KeysState& st, int& idx, int count, bool wrapSel = true) {
    if (count <= 0) return;
    if (st.up) idx = wrapSel ? (idx - 1 + count) % count : std::max(0, idx - 1);
    if (st.down) idx = wrapSel ? (idx + 1) % count : std::min(count - 1, idx + 1);
    if (st.left) idx = wrapSel ? (idx - 6 + count) % count : std::max(0, idx - 6);
    if (st.right) idx = wrapSel ? (idx + 6) % count : std::min(count - 1, idx + 6);
    for (char c : st.word)
        if (c >= '1' && c <= '9') { int n = c - '1'; if (n < count) idx = n; }
}

String fmtClock(unsigned long mins) {
    unsigned long day = mins / 1440;
    int hh = (mins / 60) % 24;
    int mm = mins % 60;
    char buf[32];
    snprintf(buf, sizeof(buf), "Day %lu %02d:%02d %s", day + 1, hh, mm, (hh >= 6 && hh < 20) ? "DAY" : "NIGHT");
    return String(buf);
}

bool classEligible(const Cls& c) {
    if (P.lvl < c.reqLvl) return false;
    if (baseStat(0) < c.rStr || baseStat(3) < c.rInt || baseStat(1) < c.rAgi) return false;
    switch (c.reqFlag) {
        case 1: if (!(P.flags & 2)) return false; break;
        case 2: if (!(P.flags & 4)) return false; break;
        case 3: if (!(P.flags & 8)) return false; break;
        case 4: if (countItem(28) < 1) return false; break;
        case 5: if (!(P.flags & 2048)) return false; break;   // terminal knowledge
        case 6: if (!(P.flags & 4096)) return false; break;   // eternal knight ending
        default: break;
    }
    if (c.stage == 0) return false;
    const Cls& cur = gClasses[P.cls];
    if (c.stage < cur.stage) return false;
    if (c.path >= 1 && c.path <= 5 && cur.stage == 2 && cur.path != c.path && cur.path < 6) return false;
    return true;
}

bool pathAllowed(int skillPath) {
    if (skillPath == 0) return true;
    int cp = gClasses[P.cls].path;
    if (cp == skillPath) return true;
    if (cp == 6) return skillPath == 1 || skillPath == 2 || skillPath == 3;  // hybrids
    return false;
}

void showText(const String& title, const String& body, GS ret) {
    textTitle = title;
    textContent = body;
    textScroll = 0;
    textReturn = ret;
    gs = GS::TextView;
}

void applyCreation() {
    P = Player();
    P.name = inputBuf2.length() ? inputBuf2 : String("Nameless");
    P.gender = createGender;
    P.race = createRace;
    P.bg = createBg;
    int stats[6] = {10, 10, 10, 10, 10, 10};
    if (P.race >= 0 && P.race < (int)gRaces.size())
        for (int i = 0; i < 6; ++i) stats[i] += gRaces[P.race].mod[i];
    if (P.bg >= 0 && P.bg < (int)gBgs.size()) {
        const Bg& b = gBgs[P.bg];
        if (b.modA >= 0 && b.modA < 6) stats[b.modA]++;
        if (b.modB >= 0 && b.modB < 6) stats[b.modB]++;
        P.gold = 20 + b.coins;
        if (b.item >= 0) {
            addItem(b.item, 1);
            if (b.item == 4) P.equip[0] = 4;  // soldier starts with worn sword equipped
            if (b.item == 4) removeItem(4, 1);
        }
    }
    P.str = stats[0]; P.agi = stats[1]; P.vit = stats[2];
    P.intel = stats[3]; P.wis = stats[4]; P.lck = stats[5];
    P.lvl = 1; P.exp = 0; P.skillPts = 1;
    P.hp = maxHp(); P.mp = maxMp(); P.sta = maxSta();
    if (P.bg == 1) P.learned.push_back({3, 1, 0});  // apprentice knows Magic Bolt
    gHasPlayer = true;
}

void createRandomHero() {
    static const char* kHeroNames[] = {"Arin", "Kael", "Lyra", "Rowan", "Sera", "Thorne",
                                       "Aria", "Borin", "Celia", "Doran", "Elna", "Finn",
                                       "Greta", "Haldor", "Isolde", "Joren", "Kira", "Lorcan",
                                       "Mira", "Nils", "Odessa", "Perrin", "Quinn", "Rhea"};
    createRace = gRaces.empty() ? 0 : rnd(0, (int)gRaces.size() - 1);
    createBg = gBgs.empty() ? 0 : rnd(0, (int)gBgs.size() - 1);
    createGender = rnd(0, 2);
    inputBuf2 = kHeroNames[rnd(0, 23)];
    applyCreation();
    int* fields[6] = {&P.str, &P.agi, &P.vit, &P.intel, &P.wis, &P.lck};
    for (int i = 0; i < 6; ++i) {
        *fields[i] += rnd(-2, 2);
        if (*fields[i] < 6) *fields[i] = 6;
    }
    P.hp = maxHp(); P.mp = maxMp(); P.sta = maxSta();
    gSlot = 1;
    saveToSlot(1);
    logEvent("knowledge_base", "GAME_STARTED", "SUCCESS", "SUCCESS", "Zufallsheld erstellt", P.name);
    showText("THE AWAKENING", readScene("intro"), GS::LocActions);
}

void drawGame() {
    switch (gs) {
        case GS::Title: {
            frame("ETERNAL REALMS");
            putLine("THE AWAKENING", 0, TFT_GREEN);
            std::vector<String> items;
            String n1; int l1 = 0;
            bool has1 = slotSummary(1, n1, l1);
            items.push_back(has1 ? String("Continue - ") + n1 + " Lv" + String(l1) : "Continue (empty)");
            items.push_back("New Game (Slot 1)");
            items.push_back("Generate Random Hero");
            items.push_back("Load Game");
            drawSelList(items, sel);
            putLine("Arrow keys + ENTER. ESC = exit.", 8, TFT_DARKGREY);
            break;
        }
        case GS::CreateName: {
            frame("CHARACTER CREATION");
            putLine("Your name:", 0, TFT_CYAN);
            putLine(inputBuf2 + "|", 1, TFT_GREEN);
            putLine("ENTER = next   ESC = back", 3, TFT_DARKGREY);
            break;
        }
        case GS::CreateRace: {
            frame("CHOOSE RACE");
            std::vector<String> items;
            for (auto& r : gRaces) items.push_back(r.name);
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gRaces.size()) putLine(gRaces[sel].desc, 7, TFT_DARKGREY);
            break;
        }
        case GS::CreateBg: {
            frame("CHOOSE BACKGROUND");
            std::vector<String> items;
            for (auto& b : gBgs) items.push_back(b.name);
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gBgs.size()) putLine(gBgs[sel].desc, 7, TFT_DARKGREY);
            break;
        }
        case GS::CreateGender: {
            frame("PRESENTATION");
            drawSelList({"Female", "Male", "Non-binary"}, sel);
            break;
        }
        case GS::Main: {
            frame(P.name + " Lv" + String(P.lvl) + " " + (P.cls >= 0 && P.cls < (int)gClasses.size() ? gClasses[P.cls].name : String("?")));
            putLine("HP " + String(P.hp) + "/" + String(maxHp()) + "  MP " + String(P.mp) + "/" + String(maxMp()) +
                        "  Gold " + String(P.gold),
                    0, TFT_GREEN);
            putLine(String(gLocs[P.loc].name) + " - " + fmtClock(P.gameMin), 1, TFT_CYAN);
            std::vector<String> items = {"Character", "Inventory", "Skills", "Quests", "World Map",
                                         "Crafting", "Bestiary", "Save / Load", "Exit Realm"};
            drawSelList(items, sel);
            break;
        }
        case GS::Character: {
            frame("CHARACTER STATUS");
            putLine(P.name + " - " + (P.race >= 0 && P.race < (int)gRaces.size() ? gRaces[P.race].name : String("?")) +
                        " Lv" + String(P.lvl),
                    0, TFT_CYAN);
            putLine("HP " + String(P.hp) + "/" + String(maxHp()) + " MP " + String(P.mp) + "/" + String(maxMp()) +
                        " ST " + String(P.sta) + "/" + String(maxSta()),
                    1);
            putLine("EXP " + String(P.exp) + "/" + String(expNext()) + "  PTS " + String(P.statPts), 2);
            const char* names[6] = {"STR", "AGI", "VIT", "INT", "WIS", "LCK"};
            for (int i = 0; i < 6; ++i) {
                String ln = String(sel == i ? ">" : " ") + " " + names[i] + ": " + String(baseStat(i));
                int r = 3 + i / 3;
                auto& d = M5Cardputer.Display;
                d.setTextColor(sel == i ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                d.drawString(ln, 6 + (i % 3) * 78, 22 + r * 11);
            }
            M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
            foot("ENTER=+1 STAT  C=CLASS  ESC=BACK");
            break;
        }
        case GS::Inventory: {
            frame("INVENTORY (Gold " + String(P.gold) + ")");
            std::vector<String> items;
            if (P.inv.empty()) items.push_back("(empty)");
            for (auto& it : P.inv) {
                bool eq = false;
                for (int s2 = 0; s2 < 10; ++s2) if (P.equip[s2] == it.def && it.n == 1) eq = true;
                items.push_back(gItems[it.def].name + (it.n > 1 ? " x" + String(it.n) : String("")) + (eq ? " [E]" : ""));
            }
            drawSelList(items, sel);
            foot("ENTER=USE/EQUIP   ESC=BACK");
            break;
        }
        case GS::Skills: {
            frame("SKILLS (SP " + String(P.skillPts) + ")");
            std::vector<String> items;
            for (auto& l : P.learned) items.push_back(gSkills[l.id].name + " Lv" + String(l.lvl));
            for (int i = 0; i < (int)gSkills.size(); ++i) {
                if (hasSkill(i)) continue;
                const Skill& sk = gSkills[i];
                if (P.lvl >= sk.reqLvl && pathAllowed(sk.path))
                    items.push_back("Learn: " + sk.name);
            }
            if (items.empty()) items.push_back("(none)");
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)P.learned.size())
                putLine(gSkills[P.learned[sel].id].desc, 7, TFT_DARKGREY);
            foot("ENTER=LEARN   ESC=BACK");
            break;
        }
        case GS::Classes: {
            frame("CLASS EVOLUTION");
            std::vector<String> items;
            for (auto& c : gClasses) {
                String mark = classEligible(c) ? " *" : "";
                items.push_back(c.name + mark);
            }
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gClasses.size()) {
                putLine(gClasses[sel].reqText, 7, TFT_DARKGREY);
                putLine(classEligible(gClasses[sel]) ? "ENTER = BECOME" : "NOT YET", 8, TFT_GREEN);
            }
            foot("ESC=BACK");
            break;
        }
        case GS::Quests: {
            frame("QUESTS");
            std::vector<String> items;
            for (int i = 0; i < (int)gQuests.size(); ++i) {
                String st = questDoneBit(i) ? "[done]" : "[active]";
                items.push_back(st + " " + gQuests[i].name);
            }
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gQuests.size()) {
                auto w = wrap2(gQuests[sel].desc, 38);
                for (size_t i = 0; i < w.size() && i < 2; ++i) putLine(w[i], 7 + (int)i, TFT_DARKGREY);
            }
            break;
        }
        case GS::MapList: {
            frame("WORLD MAP");
            std::vector<String> items;
            for (int i = 0; i < (int)gLocs.size(); ++i)
                items.push_back(gLocs[i].name + (i == P.loc ? " (here)" : ""));
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gLocs.size()) putLine(gLocs[sel].desc, 7, TFT_DARKGREY);
            foot("ENTER=TRAVEL   ESC=BACK");
            break;
        }
        case GS::LocActions: {
            frame(gLocs[P.loc].name);
            putLine(gLocs[P.loc].region + " - " + fmtClock(P.gameMin), 0, TFT_CYAN);
            putLine(gLocs[P.loc].desc, 1);
            std::vector<String> items;
            items.push_back("Look around");
            items.push_back("Hunt monsters");
            if (gLocs[P.loc].gatherItem >= 0) items.push_back("Gather");
            if (gLocs[P.loc].shop) items.push_back("Shop");
            items.push_back(gLocs[P.loc].inn ? "Rest at inn (10g)" : "Camp rest");
            if (P.loc == 0 && !(P.flags & 1)) items.push_back("Talk to Elder Maren");
            if (P.loc == 5 && !(P.flags & 16)) items.push_back("Join Adventurers Guild");
            if (P.loc == 5 && (P.flags & 16) && !(P.flags & 512) && !(P.flags & 1024)) items.push_back("Council Hearing");
            if (P.loc == 9 && P.qprog[15] < 1) items.push_back("Descend Abyss Rift");
            if (P.loc == 6 && !(P.flags & 2048)) items.push_back("Ancient Terminal");
            if (P.loc == 11 && P.qprog[14] < 1) items.push_back(String("Challenge Young Dragon"));
            if (P.loc == 11 && P.qprog[14] >= 1 && P.qprog[17] < 1) items.push_back("Face the Grave Warden");
            if (P.loc == 5 && (P.flags & 16) && !(P.flags & 512) && !(P.flags & 1024)) items.push_back("Council Hearing");
    if (P.loc == 9 && P.qprog[15] < 1) items.push_back("Descend Abyss Rift");
    if (P.loc == 6 && !(P.flags & 2048)) items.push_back("Ancient Terminal");
    if (P.loc == 11 && P.qprog[14] < 1) items.push_back(String("Challenge Young Dragon"));
    if (P.loc == 11 && P.qprog[14] >= 1 && P.qprog[17] < 1) items.push_back("Face the Grave Warden");
    if (gLocs[P.loc].dungeon) items.push_back("Enter the Catacombs");
            items.push_back("Travel (map)");
            items.push_back("Leave to menu");
            drawSelList(items, sel);
            break;
        }
        case GS::Shop: {
            frame("SHOP (Gold " + String(P.gold) + ")");
            std::vector<int> sale;
            if (gLocs[P.loc].shop == 1) sale = {0, 2, 4, 5, 11, 13, 23};
            else sale = {0, 1, 2, 3, 5, 7, 9, 12, 15, 17, 20, 22};
            std::vector<String> items;
            for (int id : sale) items.push_back(gItems[id].name + " - " + String(gItems[id].price) + "g");
            drawSelList(items, sel);
            foot("ENTER=BUY   ESC=BACK");
            break;
        }
        case GS::Craft: {
            frame("CRAFTING (gathered " + String(P.profGather) + ", crafted " + String(P.profCraft) + ")");
            std::vector<String> items;
            for (auto& r : kRecipes)
                items.push_back(String(r.name) + " (" + gItems[r.needItem].name + " x" + String(r.needN) +
                                " -> " + gItems[r.outItem].name + ")");
            drawSelList(items, sel);
            foot("ENTER=CRAFT   ESC=BACK");
            break;
        }
        case GS::Bestiary: {
            frame("BESTIARY");
            std::vector<String> items;
            for (int i = 0; i < (int)gMons.size(); ++i) {
                bool seen = i < 64 && ((P.seenMask >> i) & 1ULL);
                items.push_back(seen ? gMons[i].name + " Lv" + String(gMons[i].lvl) : "???");
            }
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)gMons.size() && ((P.seenMask >> sel) & 1ULL))
                putLine(gMons[sel].desc, 7, TFT_DARKGREY);
            break;
        }
        case GS::SaveLoad: {
            frame(gSaveMode ? "SAVE GAME" : "LOAD GAME");
            std::vector<String> items;
            for (int i = 1; i <= 3; ++i) {
                String n; int l = 0;
                items.push_back(slotSummary(i, n, l) ? String("Slot ") + String(i) + ": " + n + " Lv" + String(l)
                                                    : String("Slot ") + String(i) + ": (empty)");
            }
            drawSelList(items, sel);
            foot("ENTER=CONFIRM   ESC=BACK");
            break;
        }
        case GS::TextView: {
            frame(textTitle);
            auto lines = wrap2(textContent, 38);
            int maxScroll = std::max(0, (int)lines.size() - 8);
            if (textScroll > maxScroll) textScroll = maxScroll;
            for (int i = 0; i < 8; ++i) {
                int idx = textScroll + i;
                if (idx < (int)lines.size()) putLine(lines[idx], i);
            }
            foot("ARROWS=SCROLL  ENTER/ESC=CONTINUE");
            break;
        }
        case GS::Dialog: {
            frame("DIALOG");
            auto lines = wrap2(dialogText, 38);
            for (size_t i = 0; i < lines.size() && i < 5; ++i) putLine(lines[i], (int)i);
            std::vector<String> items;
            if (dialogId == 0) items = {"Accept the key", "Ask about the catacombs", "Walk away"};
            else if (dialogId == 1) items = {"Side with the Crown", "Side with the Free Cities", "Walk away"};
            else if (dialogId == 2) items = {"Reset the System", "Rule as Eternal Knight", "Leave the world open"};
            drawSelList(items, sel);
            break;
        }
        case GS::Dungeon: {
            const Room& r = gRooms[P.dungeonRoom];
            frame("CATACOMBS");
            putLine(r.name, 0, TFT_CYAN);
            auto w = wrap2(r.text, 38);
            for (size_t i = 0; i < w.size() && i < 3; ++i) putLine(w[i], 1 + (int)i);
            if (P.dungeonRoom == 3 && !(P.flags & 8)) putLine("(something glints in the niche)", 4, TFT_DARKGREY);
            drawSelList({"Proceed", "Retreat to village"}, sel);
            putLine("Room " + String(P.dungeonRoom + 1) + "/" + String(gRooms.size()), 7, TFT_DARKGREY);
            break;
        }
        case GS::Combat: {
            const Mon& m = gMons[C.mon];
            frame("ENCOUNTER");
            putLine(String(m.name) + " Lv" + String(m.lvl) + (C.count > 1 ? " x" + String(C.count) : ""), 0, TFT_RED);
            putLine("HP " + String(C.hp) + "/" + String(C.maxhp), 1);
            putLine("YOU  HP " + String(P.hp) + "/" + String(maxHp()) + " MP " + String(P.mp) + "/" + String(maxMp()) +
                        " ST " + String(P.sta) + "/" + String(maxSta()),
                    2, TFT_GREEN);
            putLine(C.log1, 3);
            putLine(C.log2, 4, TFT_YELLOW);
            std::vector<String> acts = {"Attack", "Skill", "Item", "Defend", "Inspect", "Escape"};
            // draw compact action row as list starting lower
            auto& d = M5Cardputer.Display;
            for (int i = 0; i < (int)acts.size(); ++i) {
                bool s2 = i == sel;
                d.setTextColor(s2 ? TFT_GREEN : TFT_WHITE, TFT_BLACK);
                d.drawString((s2 ? ">" : " ") + acts[i], 6 + (i % 3) * 80, 88 + (i / 3) * 12);
            }
            d.setTextColor(TFT_WHITE, TFT_BLACK);
            break;
        }
        case GS::CombatSkills: {
            frame("USE SKILL");
            std::vector<String> items;
            for (auto& l : P.learned) {
                const Skill& sk = gSkills[l.id];
                items.push_back(sk.name + " Lv" + String(l.lvl) + " (" + String(sk.cost) + (sk.costKind ? " ST" : " MP") + ")");
            }
            if (items.empty()) items.push_back("(no skills learned)");
            drawSelList(items, sel);
            if (sel >= 0 && sel < (int)P.learned.size()) putLine(gSkills[P.learned[sel].id].desc, 7, TFT_DARKGREY);
            foot("ENTER=USE   ESC=BACK");
            break;
        }
        case GS::CombatItems: {
            frame("USE ITEM");
            std::vector<String> items;
            for (auto& it : P.inv)
                if (gItems[it.def].healHp > 0 || gItems[it.def].healMp > 0)
                    items.push_back(gItems[it.def].name + " x" + String(it.n));
            if (items.empty()) items.push_back("(no usable items)");
            drawSelList(items, sel);
            foot("ENTER=USE   ESC=BACK");
            break;
        }
    }
}

std::vector<String> locActionLabels() {
    std::vector<String> items;
    items.push_back("Look around");
    items.push_back("Hunt monsters");
    if (gLocs[P.loc].gatherItem >= 0) items.push_back("Gather");
    if (gLocs[P.loc].shop) items.push_back("Shop");
    items.push_back(gLocs[P.loc].inn ? "Rest at inn (10g)" : "Camp rest");
    if (P.loc == 0 && !(P.flags & 1)) items.push_back("Talk to Elder Maren");
    if (P.loc == 5 && !(P.flags & 16)) items.push_back("Join Adventurers Guild");
    if (gLocs[P.loc].dungeon) items.push_back("Enter the Catacombs");
    items.push_back("Travel (map)");
    items.push_back("Leave to menu");
    return items;
}

void processGameKeys(const Keyboard_Class::KeysState& st) {
    switch (gs) {
        case GS::Title: {
            std::vector<String> items = {"Continue", "New Game", "Load Game", "Exit Realm"};
            navArrows(st, sel, (int)items.size());
            if (st.esc) gExited = true;
            if (st.enter) {
                if (sel == 0) {
                    if (loadFromSlot(1)) { gSlot = 1; gs = GS::LocActions; sel = 0; }
                    else showText("NOTICE", "No saved game in slot 1 yet.\nStart a New Game first!", GS::Title);
                } else if (sel == 1) {
                    gs = GS::CreateName; inputBuf2 = ""; sel = 0;
                } else if (sel == 2) {
                    createRandomHero();
                } else if (sel == 3) {
                    gSaveMode = 0; gs = GS::SaveLoad; sel = 0;
                } else gExited = true;
            }
            break;
        }
        case GS::CreateName: {
            if (st.backspace && inputBuf2.length()) inputBuf2.remove(inputBuf2.length() - 1);
            for (char c : st.word)
                if (c >= 32 && c < 127 && inputBuf2.length() < 20) inputBuf2 += c;
            if (st.enter) { gs = GS::CreateRace; sel = 0; }
            if (st.esc) gs = GS::Title;
            break;
        }
        case GS::CreateRace:
            navArrows(st, sel, (int)gRaces.size());
            if (st.enter) { createRace = sel; gs = GS::CreateBg; sel = 0; }
            if (st.esc) gs = GS::CreateName;
            break;
        case GS::CreateBg:
            navArrows(st, sel, (int)gBgs.size());
            if (st.enter) { createBg = sel; gs = GS::CreateGender; sel = 0; }
            if (st.esc) gs = GS::CreateRace;
            break;
        case GS::CreateGender: {
            const char* genders[3] = {"Female", "Male", "Non-binary"};
            (void)genders;
            navArrows(st, sel, 3);
            if (st.enter) {
                createGender = sel;
                applyCreation();
                gSlot = 1;
                saveToSlot(1);
                logEvent("knowledge_base", "GAME_STARTED", "SUCCESS", "SUCCESS", "New hero created", P.name);
                showText("THE AWAKENING", readScene("intro"), GS::LocActions);
            }
            if (st.esc) gs = GS::CreateBg;
            break;
        }
        case GS::Main: {
            std::vector<String> items = {"Character", "Inventory", "Skills", "Quests", "World Map",
                                         "Crafting", "Bestiary", "Save / Load", "Exit Realm"};
            navArrows(st, sel, (int)items.size());
            if (st.esc) { gs = GS::Title; sel = 0; }
            if (st.enter) {
                switch (sel) {
                    case 0: gs = GS::Character; sel = 0; break;
                    case 1: gs = GS::Inventory; sel = 0; break;
                    case 2: gs = GS::Skills; sel = 0; break;
                    case 3: gs = GS::Quests; sel = 0; break;
                    case 4: gs = GS::MapList; sel = P.loc; break;
                    case 5: gs = GS::Craft; sel = 0; break;
                    case 6: gs = GS::Bestiary; sel = 0; break;
                    case 7: gSaveMode = 1; gs = GS::SaveLoad; sel = 0; break;
                    case 8: saveToSlot(gSlot); gs = GS::Title; sel = 0; break;
                }
            }
            break;
        }
        case GS::Character: {
            for (char c : st.word)
                if (c == 'c' || c == 'C') { gs = GS::Classes; sel = 0; return; }
            navArrows(st, sel, 6, false);
            if (st.enter) {
                if (P.statPts > 0) {
                    P.statPts--;
                    if (sel == 0) P.str++;
                    else if (sel == 1) P.agi++;
                    else if (sel == 2) P.vit++;
                    else if (sel == 3) P.intel++;
                    else if (sel == 4) P.wis++;
                    else P.lck++;
                    P.hp = std::min(P.hp, maxHp());
                    P.mp = std::min(P.mp, maxMp());
                    P.sta = std::min(P.sta, maxSta());
                }
            }
            if (st.esc) gs = GS::Main;
            break;
        }
        case GS::Inventory: {
            navArrows(st, sel, P.inv.empty() ? 1 : (int)P.inv.size(), false);
            if (st.enter && !P.inv.empty()) {
                int def = P.inv[sel].def;
                const Item& it = gItems[def];
                if (it.type == 1 || it.type == 2 || it.type == 3) {
                    int slot = it.slot;
                    if (slot >= 0 && slot < 10) {
                        int old = P.equip[slot];
                        if (old >= 0) addItem(old, 1);
                        P.equip[slot] = def;
                        removeItem(def, 1);
                        // rings: second ring slot alternates
                        saveToSlot(gSlot);
                    }
                } else if (it.healHp > 0 || it.healMp > 0) {
                    P.hp = std::min(maxHp(), P.hp + it.healHp);
                    P.mp = std::min(maxMp(), P.mp + it.healMp);
                    removeItem(def, 1);
                    saveToSlot(gSlot);
                }
            }
            if (st.esc) gs = GS::Main;
            break;
        }
        case GS::Skills: {
            int learnedCount = (int)P.learned.size();
            navArrows(st, sel, learnedCount + 8, false);
            if (st.enter && sel >= learnedCount) {
                // find next learnable matching position
                int skip = sel - learnedCount;
                int seen = -1;
                for (int i = 0; i < (int)gSkills.size(); ++i) {
                    if (hasSkill(i)) continue;
                    const Skill& sk = gSkills[i];
                    if (!(P.lvl >= sk.reqLvl && pathAllowed(sk.path))) continue;
                    seen++;
                    if (seen == skip) {
                        if (P.skillPts > 0) {
                            P.skillPts--;
                            P.learned.push_back({i, 1, 0});
                            saveToSlot(gSlot);
                        }
                        break;
                    }
                }
            }
            if (st.esc) gs = GS::Main;
            break;
        }
        case GS::Classes: {
            navArrows(st, sel, (int)gClasses.size(), false);
            if (st.enter && sel >= 0 && sel < (int)gClasses.size() && classEligible(gClasses[sel])) {
                P.cls = sel;
                P.hp = std::min(P.hp, maxHp());
                P.mp = std::min(P.mp, maxMp());
                logEvent("knowledge_base", "CLASS_CHOSEN", "SUCCESS", "SUCCESS", "Klasse gewaehlt", gClasses[sel].name);
                saveToSlot(gSlot);
                gs = GS::Character;
            }
            if (st.esc) gs = GS::Character;
            break;
        }
        case GS::Quests:
            navArrows(st, sel, (int)gQuests.size(), false);
            if (st.esc) gs = GS::Main;
            break;
        case GS::MapList: {
            navArrows(st, sel, (int)gLocs.size(), false);
            if (st.enter) {
                int dest = sel;
                if (dest != P.loc) travelTo(dest);
                gs = GS::LocActions;
                sel = 0;
            }
            if (st.esc) gs = GS::Main;
            break;
        }
        case GS::LocActions: {
            auto items = locActionLabels();
            navArrows(st, sel, (int)items.size(), false);
            if (st.esc) { gs = GS::Main; sel = 0; break; }
            if (st.enter) {
                String act = items[sel];
                if (act == "Look around") {
                    showText(gLocs[P.loc].name, gLocs[P.loc].desc + "\n\nRegion: " + gLocs[P.loc].region +
                                                  "\nDanger level: " + String(gLocs[P.loc].danger) +
                                                  (gLocs[P.loc].inn ? "\nAn inn is open here." : "") +
                                                  (gLocs[P.loc].shop ? "\nA shop is open here." : ""),
                             GS::LocActions);
                } else if (act == "Hunt monsters") {
                    startCombat(spawnForLoc(P.loc), rnd(1, 3));
                } else if (act == "Gather") {
                    gatherAtLoc();
                } else if (act == "Shop") {
                    gs = GS::Shop; sel = 0;
                } else if (act.startsWith("Rest") || act.startsWith("Camp")) {
                    restAtLoc(gLocs[P.loc].inn != 0);
                } else if (act == "Talk to Elder Maren") {
                    dialogId = 0;
                    dialogText = readScene("elder");
                    gs = GS::Dialog;
                    sel = 0;
                } else if (act == "Join Adventurers Guild") {
                    P.flags |= 16;
                    refreshQuests();
                    saveToSlot(gSlot);
                    showText("GUILD", "You swear the oath. From now on, the Adventurers Guild "
                                      "has your back - and your debts.", GS::LocActions);
                } else if (act == "Enter the Catacombs") {
                    dungeonEnter();
                } else if (act == "Council Hearing") {
                    dialogId = 1;
                    dialogText = readScene("kingdoms");
                    gs = GS::Dialog;
                    sel = 0;
                } else if (act == "Descend Abyss Rift") {
                    P.qprog[15] = 1;
                    refreshQuests();
                    saveToSlot(gSlot);
                    showText("THE ABYSS", readScene("abyss"), GS::LocActions);
                } else if (act == "Ancient Terminal") {
                    P.flags |= 2048;
                    refreshQuests();
                    saveToSlot(gSlot);
                    showText("WORLD SYSTEM", readScene("terminal"), GS::LocActions);
                } else if (act == "Challenge Young Dragon") {
                    startCombat(19, 1);
                } else if (act == "Face the Grave Warden") {
                    startCombat(18, 1);
                } else if (act == "Travel (map)") {
                    gs = GS::MapList; sel = P.loc;
                } else {
                    gs = GS::Main; sel = 0;
                }
            }
            break;
        }
        case GS::Shop: {
            std::vector<int> sale;
            if (gLocs[P.loc].shop == 1) sale = {0, 2, 4, 5, 11, 13, 23};
            else sale = {0, 1, 2, 3, 5, 7, 9, 12, 15, 17, 20, 22};
            navArrows(st, sel, (int)sale.size(), false);
            if (st.enter && sel >= 0 && sel < (int)sale.size()) {
                int id = sale[sel];
                if (P.gold >= gItems[id].price) {
                    P.gold -= gItems[id].price;
                    addItem(id, 1);
                    saveToSlot(gSlot);
                }
            }
            if (st.esc) gs = GS::LocActions;
            break;
        }
        case GS::Craft: {
            navArrows(st, sel, 4, false);
            if (st.enter) craftAt(sel);
            if (st.esc) gs = GS::Main;
            break;
        }
        case GS::Bestiary:
            navArrows(st, sel, (int)gMons.size(), false);
            if (st.esc) gs = GS::Main;
            break;
        case GS::SaveLoad: {
            navArrows(st, sel, 3, false);
            if (st.enter) {
                int slot = sel + 1;
                if (gSaveMode == 1) {
                    gSlot = slot;
                    saveToSlot(slot);
                    gs = GS::Main;
                } else {
                    if (loadFromSlot(slot)) {
                        gSlot = slot;
                        gs = GS::Main;
                        sel = 0;
                    } else {
                        showText("NOTICE", "Slot " + String(slot) + " is empty or corrupted.", GS::SaveLoad);
                    }
                }
            }
            if (st.esc) gs = gHasPlayer ? GS::Main : GS::Title;
            break;
        }
        case GS::TextView: {
            if (st.up && textScroll > 0) textScroll--;
            if (st.down) textScroll++;
            if (st.left) textScroll = std::max(0, textScroll - 8);
            if (st.right) textScroll += 8;
            if (st.enter || st.esc) {
                if (textReturn == GS::Dungeon && P.dungeonRoom >= 0 && P.dungeonRoom < (int)gRooms.size()) {
                    gs = GS::Dungeon;
                } else {
                    gs = textReturn;
                }
                sel = 0;
            }
            break;
        }
        case GS::Dialog: {
            navArrows(st, sel, 3, false);
            if (st.enter) {
                if (dialogId == 0) {
                    if (sel == 0) {
                        P.flags |= 1;
                        addItem(31, 1);  // Old Iron Key
                        P.flags |= 32;   // catacombs open
                        refreshQuests();
                        saveToSlot(gSlot);
                        textContent = "Elder Maren presses a warm iron key into your hand.\n\n"
                                      "\"The south field first, then the hill. Come back alive.\"";
                        textTitle = "ELDER MAREN";
                        textScroll = 0;
                        textReturn = GS::LocActions;
                        gs = GS::TextView;
                    } else if (sel == 1) {
                        textTitle = "ELDER MAREN";
                        textContent = readScene("elder");
                        textScroll = 0;
                        textReturn = GS::LocActions;
                        gs = GS::TextView;
                    } else {
                        gs = GS::LocActions;
                    }
                } else if (dialogId == 1) {
                    if (sel == 0) {
                        P.flags |= 512;
                        P.gold += 100;
                        refreshQuests();
                        saveToSlot(gSlot);
                        showText("THE CROWN", readScene("kingdoms_royal"), GS::LocActions);
                    } else if (sel == 1) {
                        P.flags |= 1024;
                        addItem(20, 1);  // Sapphire Ring
                        refreshQuests();
                        saveToSlot(gSlot);
                        showText("FREE CITIES", readScene("kingdoms_free"), GS::LocActions);
                    } else {
                        gs = GS::LocActions;
                    }
                } else if (dialogId == 2) {
                    const char* scene = sel == 0 ? "ending_reset" : sel == 1 ? "ending_rule" : "ending_open";
                    if (sel == 1) P.flags |= 4096;  // Eternal Knight
                    P.flags |= 8192;
                    saveToSlot(gSlot);
                    showText("ETERNAL REALMS", readScene(scene), GS::LocActions);
                }
                sel = 0;
            }
            if (st.esc) gs = GS::LocActions;
            break;
        }
        case GS::Dungeon: {
            navArrows(st, sel, 2, false);
            if (st.enter) {
                if (sel == 0) {
                    if (P.dungeonRoom == 0 && !(P.flags & 32)) {
                        showText("SEALED GATE", "The gate is sealed. Elder Maren's key is needed.", GS::Dungeon);
                    } else {
                        dungeonProceed();
                    }
                } else {
                    P.dungeonRoom = -1;
                    P.loc = 10;
                    saveToSlot(gSlot);
                    gs = GS::LocActions;
                    sel = 0;
                }
            }
            if (st.esc) {
                P.dungeonRoom = -1;
                gs = GS::LocActions;
                sel = 0;
            }
            break;
        }
        case GS::Combat: {
            navArrows(st, sel, 6, false);
            if (st.enter) {
                if (sel == 0) {
                    playerStrike(physHit(), 0, "Attack");
                    afterPlayerAction();
                } else if (sel == 1) {
                    gs = GS::CombatSkills; sel = 0;
                } else if (sel == 2) {
                    gs = GS::CombatItems; sel = 0;
                } else if (sel == 3) {
                    C.guardTurns = 1;
                    C.log1 = "You brace. Next hit halved.";
                    afterPlayerAction();
                } else if (sel == 4) {
                    const Mon& m = gMons[C.mon];
                    C.log1 = String("Inspect: weak to ") + elementName(m.weak) + ". " + m.desc;
                } else {
                    const Mon& m = gMons[C.mon];
                    int chance = m.boss ? 20 : 65 - (m.lvl - P.lvl) * 5;
                    if (rndPct() < chance) {
                        gs = GS::LocActions;
                        sel = 0;
                        C.log1 = "";
                    } else {
                        C.log1 = "Could not escape!";
                        afterPlayerAction();
                    }
                }
            }
            break;
        }
        case GS::CombatSkills: {
            navArrows(st, sel, (int)P.learned.size(), false);
            if (st.enter && !P.learned.empty()) {
                if (playerUseSkill(sel)) {
                    gs = GS::Combat;
                    sel = 0;
                    afterPlayerAction();
                }
            }
            if (st.esc) { gs = GS::Combat; sel = 1; }
            break;
        }
        case GS::CombatItems: {
            std::vector<int> usable;
            for (int i = 0; i < (int)P.inv.size(); ++i)
                if (gItems[P.inv[i].def].healHp > 0 || gItems[P.inv[i].def].healMp > 0) usable.push_back(i);
            navArrows(st, sel, usable.empty() ? 1 : (int)usable.size(), false);
            if (st.enter && !usable.empty()) {
                if (playerUseConsumable(usable[sel])) {
                    gs = GS::Combat;
                    sel = 0;
                    afterPlayerAction();
                }
            }
            if (st.esc) { gs = GS::Combat; sel = 2; }
            break;
        }
        default:
            break;
    }
}

}  // namespace

void realmsEnter() {
    loadContent();
    gs = GS::Title;
    sel = 0;
    gExited = false;
}
bool realmsExited() { return gExited; }
void realmsResetExited() { gExited = false; }
void realmsDraw() { drawGame(); }
void realmsProcessKeys(const Keyboard_Class::KeysState& st) { processGameKeys(st); }
